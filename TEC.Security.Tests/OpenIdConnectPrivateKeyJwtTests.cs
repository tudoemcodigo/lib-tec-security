using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using TEC.Security.OpenIdConnect;
using TEC.Security.Tokens;
using TEC.Security.Tests.Fakes;

namespace TEC.Security.Tests;

/// <summary>Private Key JWT (RFC 7523): a asserção é assinada, vinculada ao cliente e ao endpoint, e nenhum segredo trafega.</summary>
public sealed class OpenIdConnectPrivateKeyJwtTests
{
    private const string Endpoint = "https://idp.test/oauth2/token";
    private const string ClientId = "servico";

    [Test]
    public async Task Rsa_assertion_is_signed_rs256_and_bound_to_client_and_endpoint()
    {
        using var rsa = RSA.Create(2048);
        string token = OpenIdConnectAccessTokenProvider.CreateClientAssertion(rsa.ExportPkcs8PrivateKeyPem(), ClientId, Endpoint, DateTimeOffset.UtcNow, "jti-rsa");

        var jwt = new JsonWebTokenHandler().ReadJsonWebToken(token);
        await Assert.That(jwt.Alg).IsEqualTo("RS256");
        await Assert.That(jwt.Issuer).IsEqualTo(ClientId);
        await Assert.That(jwt.Subject).IsEqualTo(ClientId);
        await Assert.That(jwt.Audiences.Single()).IsEqualTo(Endpoint);
        await Assert.That(jwt.Id).IsEqualTo("jti-rsa");
        await Assert.That(jwt.ValidTo - jwt.ValidFrom).IsEqualTo(TimeSpan.FromSeconds(60));

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            IssuerSigningKey = new RsaSecurityKey(rsa.ExportParameters(false)),
            ValidIssuer = ClientId,
            ValidAudience = Endpoint
        });
        await Assert.That(result.IsValid).IsTrue();
    }

    [Test]
    public async Task Ec_p256_assertion_is_signed_es256()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string token = OpenIdConnectAccessTokenProvider.CreateClientAssertion(ecdsa.ExportPkcs8PrivateKeyPem(), ClientId, Endpoint, DateTimeOffset.UtcNow, "jti-ec");

        var jwt = new JsonWebTokenHandler().ReadJsonWebToken(token);
        await Assert.That(jwt.Alg).IsEqualTo("ES256");

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            IssuerSigningKey = new ECDsaSecurityKey(ecdsa),
            ValidIssuer = ClientId,
            ValidAudience = Endpoint
        });
        await Assert.That(result.IsValid).IsTrue();
    }

    [Test]
    public async Task Ec_curve_other_than_p256_is_refused()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        string pem = ecdsa.ExportPkcs8PrivateKeyPem();

        await Assert.That(() => OpenIdConnectAccessTokenProvider.CreateClientAssertion(pem, ClientId, Endpoint, DateTimeOffset.UtcNow, "x"))
            .Throws<InvalidOperationException>();
    }

    [Test]
    public async Task Invalid_pem_is_refused_without_echoing_the_key()
    {
        const string garbage = "NAO-E-UMA-CHAVE-PRIVADA";

        var thrown = await Assert.That(() => OpenIdConnectAccessTokenProvider.CreateClientAssertion(garbage, ClientId, Endpoint, DateTimeOffset.UtcNow, "x"))
            .Throws<InvalidOperationException>();
        await Assert.That(thrown!.Message.Contains(garbage, StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task Provider_sends_assertion_and_never_a_client_secret()
    {
        using var rsa = RSA.Create(2048);
        var handler = new CapturingTokenHandler();
        var options = new OpenIdConnectClientOptions
        {
            TokenEndpoint = Endpoint,
            ClientId = ClientId,
            AuthType = OpenIdConnectM2MAuthType.PrivateKeyJwt,
            PrivateKeySecretName = "chave-m2m"
        };
        using var provider = new OpenIdConnectAccessTokenProvider(new HttpClient(handler), options,
            new FakeSecretReader(rsa.ExportPkcs8PrivateKeyPem()));

        var token = await provider.GetTokenAsync(["api.ler"]);

        var form = ParseForm(handler.Body!);
        await Assert.That(form.ContainsKey("client_secret")).IsFalse();
        await Assert.That(form["client_assertion_type"]).IsEqualTo(OpenIdConnectAccessTokenProvider.ClientAssertionType);
        await Assert.That(form["grant_type"]).IsEqualTo("client_credentials");
        await Assert.That(form["client_id"]).IsEqualTo(ClientId);

        var jwt = new JsonWebTokenHandler().ReadJsonWebToken(form["client_assertion"]);
        await Assert.That(jwt.Subject).IsEqualTo(ClientId);
        await Assert.That(jwt.Audiences.Single()).IsEqualTo(Endpoint);
        await Assert.That(token.Token).IsEqualTo("token-do-idp");
    }

    [Test]
    public async Task Missing_key_in_vault_fails_closed()
    {
        var options = new OpenIdConnectClientOptions
        {
            TokenEndpoint = Endpoint,
            ClientId = ClientId,
            AuthType = OpenIdConnectM2MAuthType.PrivateKeyJwt,
            PrivateKeySecretName = "chave-ausente"
        };
        using var provider = new OpenIdConnectAccessTokenProvider(new HttpClient(new CapturingTokenHandler()), options, new FakeSecretReader(null));

        // A classe base embrulha a falha: o motivo vai ao log, não à resposta
        await Assert.That(async () => await provider.GetTokenAsync(["api.ler"])).ThrowsExactly<SecurityTokenAcquisitionException>();
    }

    [Test]
    public async Task Private_key_jwt_without_key_name_is_refused_at_startup()
    {
        var options = new OpenIdConnectClientOptions
        {
            TokenEndpoint = Endpoint,
            ClientId = ClientId,
            AuthType = OpenIdConnectM2MAuthType.PrivateKeyJwt
        };

        await Assert.That(() => new OpenIdConnectAccessTokenProvider(new HttpClient(new CapturingTokenHandler()), options, new FakeSecretReader("x")))
            .Throws<InvalidOperationException>();
    }

    private static Dictionary<string, string> ParseForm(string body)
    {
        var form = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in body.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = pair.IndexOf('=');
            form[Uri.UnescapeDataString(pair[..eq])] = Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
        }
        return form;
    }

    /// <summary>Responde um token fixo e guarda o corpo enviado ao endpoint.</summary>
    private sealed class CapturingTokenHandler : HttpMessageHandler
    {
        public string? Body { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"access_token\":\"token-do-idp\",\"token_type\":\"Bearer\",\"expires_in\":300}", Encoding.UTF8, "application/json")
            };
        }
    }
}
