using System.Collections.Concurrent;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Xml;
using Platform.Authz.Domain.Abstractions;

namespace Platform.Authz.Enterprise.Saml;

public sealed class EnterpriseSamlCertificateValidator(ISentinelEditionInfo editionInfo) : ISamlCertificateValidator
{
    public void ValidateCertificatePem(string certificatePem)
    {
        if (!editionInfo.IsFeatureEnabled(SentinelFeatures.SamlSso))
            throw new EnterpriseFeatureUnavailableException(SentinelFeatures.SamlSso);
        using var _ = SamlProtocolHelper.ParseCertificatePem(certificatePem);
    }
}

/// <summary>
/// Hardened SAML 2.0 Service Provider (SP) protocol helper:
/// - XXE-safe XML parsing (DtdProcessing.Prohibit, XmlResolver = null)
/// - XML-DSig verification pinned to the configured IdP X.509 certificate
/// - XML Signature Wrapping (XSW) prevention (validates signature covers the exact Response or Assertion being read)
/// - Strict AudienceRestriction, Recipient, InResponseTo, and NotBefore/NotOnOrAfter (+/- 2 min skew) enforcement
/// - Assertion ID replay cache
/// </summary>
public static class SamlProtocolHelper
{
    private const string SamlNs = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string SamlpNs = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string MdNs = "urn:oasis:names:tc:SAML:2.0:metadata";
    private const string DsNs = SignedXml.XmlDsigNamespaceUrl;

    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(2);
    private static readonly ConcurrentDictionary<string, DateTimeOffset> SeenAssertionIds = new(StringComparer.Ordinal);

    public static X509Certificate2 ParseCertificatePem(string pem)
    {
        if (string.IsNullOrWhiteSpace(pem))
            throw new ArgumentException("IdP X.509 certificate PEM is required.");
        try
        {
            return X509Certificate2.CreateFromPem(pem.Trim());
        }
        catch (Exception ex)
        {
            throw new ArgumentException($"Invalid IdP X.509 certificate PEM: {ex.Message}", ex);
        }
    }

    public static string BuildSpMetadataXml(string spEntityId, string acsUrl)
    {
        var safeEntity = System.Security.SecurityElement.Escape(spEntityId);
        var safeAcs = System.Security.SecurityElement.Escape(acsUrl);
        return $"""
            <?xml version="1.0" encoding="UTF-8"?>
            <md:EntityDescriptor xmlns:md="{MdNs}" entityID="{safeEntity}">
              <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="{SamlpNs}">
                <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
                <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{safeAcs}" index="0" isDefault="true" />
              </md:SPSSODescriptor>
            </md:EntityDescriptor>
            """;
    }

    public static (string RequestId, string RedirectUrl) BuildHttpRedirectAuthnRequest(
        string ssoUrl,
        string spEntityId,
        string acsUrl,
        string relayState,
        DateTimeOffset nowUtc)
    {
        var requestId = "_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        var issueInstant = nowUtc.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ");
        var safeEntity = System.Security.SecurityElement.Escape(spEntityId);
        var safeAcs = System.Security.SecurityElement.Escape(acsUrl);
        var safeDest = System.Security.SecurityElement.Escape(ssoUrl);

        var xml = $"""
            <samlp:AuthnRequest xmlns:samlp="{SamlpNs}" xmlns:saml="{SamlNs}" ID="{requestId}" Version="2.0" IssueInstant="{issueInstant}" Destination="{safeDest}" AssertionConsumerServiceURL="{safeAcs}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
              <saml:Issuer>{safeEntity}</saml:Issuer>
              <samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" AllowCreate="true" />
            </samlp:AuthnRequest>
            """;

        byte[] deflated;
        using (var ms = new MemoryStream())
        {
            using (var ds = new DeflateStream(ms, CompressionLevel.Optimal, leaveOpen: true))
            {
                var bytes = Encoding.UTF8.GetBytes(xml);
                ds.Write(bytes, 0, bytes.Length);
            }
            deflated = ms.ToArray();
        }

        var samlRequestParam = Uri.EscapeDataString(Convert.ToBase64String(deflated));
        var relayParam = Uri.EscapeDataString(relayState);
        var sep = ssoUrl.Contains('?') ? "&" : "?";
        var redirect = $"{ssoUrl}{sep}SAMLRequest={samlRequestParam}&RelayState={relayParam}";
        return (requestId, redirect);
    }

    public static ValidatedSamlAssertion ValidateSamlResponse(
        string base64SamlResponse,
        string providerId,
        string expectedIdpEntityId,
        string expectedSpEntityId,
        string expectedAcsUrl,
        string? expectedInResponseTo,
        string idpCertificatePem,
        string emailAttribute,
        string displayNameAttribute,
        string? groupsAttribute,
        DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(base64SamlResponse))
            throw new UnauthorizedAccessException("Missing SAMLResponse payload.");

        byte[] xmlBytes;
        try
        {
            xmlBytes = Convert.FromBase64String(base64SamlResponse.Trim());
        }
        catch (FormatException)
        {
            throw new UnauthorizedAccessException("Malformed Base64 SAMLResponse.");
        }

        // 1. XXE-safe XML parse
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        var readerSettings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersFromEntities = 1024,
            MaxCharactersInDocument = 1_048_576
        };
        using (var ms = new MemoryStream(xmlBytes))
        using (var xr = XmlReader.Create(ms, readerSettings))
        {
            doc.Load(xr);
        }

        var nsm = new XmlNamespaceManager(doc.NameTable);
        nsm.AddNamespace("samlp", SamlpNs);
        nsm.AddNamespace("saml", SamlNs);
        nsm.AddNamespace("ds", DsNs);

        var responseEl = doc.DocumentElement;
        if (responseEl is null || responseEl.LocalName != "Response" || responseEl.NamespaceURI != SamlpNs)
            throw new UnauthorizedAccessException("SAML payload root must be a samlp:Response element.");

        // 2. Check StatusCode == Success
        var statusCode = responseEl.SelectSingleNode("samlp:Status/samlp:StatusCode/@Value", nsm)?.Value;
        if (!string.Equals(statusCode, "urn:oasis:names:tc:SAML:2.0:status:Success", StringComparison.Ordinal))
            throw new UnauthorizedAccessException($"SAML IdP returned non-success status '{statusCode ?? "unknown"}'.");

        // 3. Check InResponseTo (if SP-initiated)
        if (!string.IsNullOrWhiteSpace(expectedInResponseTo))
        {
            var respInResponseTo = responseEl.GetAttribute("InResponseTo");
            if (!string.Equals(respInResponseTo, expectedInResponseTo, StringComparison.Ordinal))
                throw new UnauthorizedAccessException("SAML Response InResponseTo does not match active authentication request.");
        }

        // 4. Verify XML-DSig with XSW protection:
        //    Accept ONLY a valid signature pinned to IdP X.509 cert whose single Reference URI covers
        //    either the root <Response> OR the exact direct child <Assertion> we extract attributes from.
        using var idpCert = ParseCertificatePem(idpCertificatePem);

        var directAssertions = responseEl.SelectNodes("saml:Assertion", nsm);
        if (directAssertions is null || directAssertions.Count != 1 || directAssertions[0] is not XmlElement assertionEl)
            throw new UnauthorizedAccessException("SAML Response must contain exactly one direct Assertion element.");

        var responseSigned = VerifyDirectElementSignature(doc, responseEl, idpCert, nsm);
        var assertionSigned = VerifyDirectElementSignature(doc, assertionEl, idpCert, nsm);
        if (!responseSigned && !assertionSigned)
            throw new UnauthorizedAccessException("SAML Response/Assertion failed XML digital signature verification against the configured IdP certificate.");

        // 5. Verify Issuer matches configured IdP Entity ID
        var issuer = (assertionEl.SelectSingleNode("saml:Issuer", nsm)?.InnerText
                      ?? responseEl.SelectSingleNode("saml:Issuer", nsm)?.InnerText)?.Trim();
        if (!string.Equals(issuer, expectedIdpEntityId.Trim(), StringComparison.Ordinal))
            throw new UnauthorizedAccessException($"SAML Issuer '{issuer}' does not match configured IdP Entity ID '{expectedIdpEntityId}'.");

        // 6. Verify Assertion ID & Replay Protection
        var assertionId = assertionEl.GetAttribute("ID").Trim();
        if (string.IsNullOrWhiteSpace(assertionId))
            throw new UnauthorizedAccessException("SAML Assertion is missing required ID attribute.");

        // 7. Verify Conditions (NotBefore, NotOnOrAfter, AudienceRestriction)
        var conditionsEl = assertionEl.SelectSingleNode("saml:Conditions", nsm) as XmlElement
            ?? throw new UnauthorizedAccessException("SAML Assertion is missing required Conditions element.");

        var notBeforeRaw = conditionsEl.GetAttribute("NotBefore");
        var notOnOrAfterRaw = conditionsEl.GetAttribute("NotOnOrAfter");
        if (DateTimeOffset.TryParse(notBeforeRaw, out var notBefore) && nowUtc + ClockSkew < notBefore)
            throw new UnauthorizedAccessException("SAML Assertion is not yet valid (NotBefore).");
        if (!DateTimeOffset.TryParse(notOnOrAfterRaw, out var notOnOrAfter) || nowUtc - ClockSkew >= notOnOrAfter)
            throw new UnauthorizedAccessException("SAML Assertion has expired (NotOnOrAfter).");

        var audiences = conditionsEl.SelectNodes("saml:AudienceRestriction/saml:Audience", nsm)?
            .Cast<XmlNode>()
            .Select(n => n.InnerText.Trim())
            .ToList() ?? [];
        if (!audiences.Contains(expectedSpEntityId.Trim(), StringComparer.Ordinal))
            throw new UnauthorizedAccessException($"SAML AudienceRestriction does not include SP Entity ID '{expectedSpEntityId}'.");

        // 8. Verify SubjectConfirmationData Recipient & InResponseTo
        var scdEl = assertionEl.SelectSingleNode("saml:Subject/saml:SubjectConfirmation/saml:SubjectConfirmationData", nsm) as XmlElement;
        if (scdEl is not null)
        {
            var recipient = scdEl.GetAttribute("Recipient");
            if (!string.IsNullOrWhiteSpace(recipient) && !string.Equals(recipient, expectedAcsUrl, StringComparison.OrdinalIgnoreCase))
                throw new UnauthorizedAccessException($"SAML Recipient '{recipient}' does not match ACS URL '{expectedAcsUrl}'.");
            if (!string.IsNullOrWhiteSpace(expectedInResponseTo))
            {
                var scdInResp = scdEl.GetAttribute("InResponseTo");
                if (!string.IsNullOrWhiteSpace(scdInResp) && !string.Equals(scdInResp, expectedInResponseTo, StringComparison.Ordinal))
                    throw new UnauthorizedAccessException("SAML SubjectConfirmationData InResponseTo mismatch.");
            }
        }

        // 9. Replay check (register Assertion ID until NotOnOrAfter + ClockSkew)
        PruneExpiredReplayEntries(nowUtc);
        var replayKey = $"{providerId}:{assertionId}";
        if (!SeenAssertionIds.TryAdd(replayKey, notOnOrAfter + ClockSkew))
            throw new UnauthorizedAccessException("SAML Assertion replay detected.");

        // 10. Extract NameID + Attributes from the verified Assertion element ONLY
        var nameId = assertionEl.SelectSingleNode("saml:Subject/saml:NameID", nsm)?.InnerText?.Trim();
        if (string.IsNullOrWhiteSpace(nameId))
            throw new UnauthorizedAccessException("SAML Assertion is missing Subject/NameID.");

        var attrMap = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var attrNodes = assertionEl.SelectNodes("saml:AttributeStatement/saml:Attribute", nsm);
        if (attrNodes is not null)
        {
            foreach (XmlElement attr in attrNodes.OfType<XmlElement>())
            {
                var name = attr.GetAttribute("Name").Trim();
                if (string.IsNullOrWhiteSpace(name)) continue;
                var vals = attr.SelectNodes("saml:AttributeValue", nsm)?
                    .Cast<XmlNode>()
                    .Select(v => v.InnerText.Trim())
                    .Where(v => !string.IsNullOrEmpty(v))
                    .ToList() ?? [];
                if (vals.Count > 0)
                    attrMap[name] = vals;
            }
        }

        var email = FirstAttribute(attrMap, emailAttribute, "email", "mail")
            ?? (nameId.Contains('@') ? nameId : throw new UnauthorizedAccessException("SAML Assertion did not include an email address."));
        var displayName = FirstAttribute(attrMap, displayNameAttribute, "displayName", "name") ?? email;
        var groups = !string.IsNullOrWhiteSpace(groupsAttribute) && attrMap.TryGetValue(groupsAttribute, out var gList)
            ? gList
            : [];

        return new ValidatedSamlAssertion(assertionId, nameId, email, displayName, groups, notOnOrAfter);
    }

    private static string? FirstAttribute(Dictionary<string, List<string>> map, params string[] keys)
    {
        foreach (var k in keys)
        {
            if (!string.IsNullOrWhiteSpace(k) && map.TryGetValue(k, out var list) && list.Count > 0)
                return list[0];
        }
        return null;
    }

    private static bool VerifyDirectElementSignature(XmlDocument doc, XmlElement targetEl, X509Certificate2 cert, XmlNamespaceManager nsm)
    {
        // Only inspect a <ds:Signature> that is a DIRECT child of targetEl
        var sigNode = targetEl.SelectSingleNode("ds:Signature", nsm) as XmlElement;
        if (sigNode is null) return false;

        var targetId = targetEl.GetAttribute("ID");
        if (string.IsNullOrWhiteSpace(targetId)) return false;

        var signedXml = new SamlSignedXml(doc);
        signedXml.LoadXml(sigNode);

        // XSW protection: ensure exactly one Reference and its URI points directly to #targetId
        if (signedXml.SignedInfo?.References is null || signedXml.SignedInfo.References.Count != 1)
            return false;

        var reference = signedXml.SignedInfo.References[0] as Reference;
        if (reference is null || !string.Equals(reference.Uri, "#" + targetId, StringComparison.Ordinal))
            return false;

        return signedXml.CheckSignature(cert, verifySignatureOnly: true);
    }

    private static void PruneExpiredReplayEntries(DateTimeOffset nowUtc)
    {
        foreach (var kv in SeenAssertionIds)
        {
            if (kv.Value < nowUtc)
                SeenAssertionIds.TryRemove(kv.Key, out _);
        }
    }

    /// <summary>Resolves SAML `ID` attributes cleanly for XML-DSig verification.</summary>
    private sealed class SamlSignedXml(XmlDocument doc) : SignedXml(doc)
    {
        public override XmlElement? GetIdElement(XmlDocument? document, string idValue)
        {
            var el = base.GetIdElement(document, idValue);
            if (el is not null || document is null) return el;
            // Strict attribute match (no XPath injection: idValue must be safe NCName)
            if (idValue.Any(c => c is '\'' or '"' or '[' or ']' or '/' or ' '))
                return null;
            return document.SelectSingleNode($"//*[@ID='{idValue}']") as XmlElement;
        }
    }
}
