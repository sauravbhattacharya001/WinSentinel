using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using WinSentinel.Core.Audits;
using WinSentinel.Core.Models;
using static WinSentinel.Core.Audits.CertificateAudit;

namespace WinSentinel.Tests.Audits;

public class CertificateAuditTests
{
    private readonly CertificateAudit _audit;

    public CertificateAuditTests()
    {
        _audit = new CertificateAudit();
    }

    private static CertificateInfo MakeValidCert(
        string subject = "CN=example.com",
        int daysUntilExpiry = 365,
        string algorithm = "sha256RSA",
        int keySize = 2048,
        string storeLabel = "Personal (Current User)",
        StoreName storeName = StoreName.My,
        StoreLocation storeLocation = StoreLocation.CurrentUser)
    {
        return new CertificateInfo
        {
            Subject = subject,
            Issuer = "CN=Trusted CA",
            Thumbprint = Guid.NewGuid().ToString("N").ToUpper(),
            NotBefore = DateTimeOffset.UtcNow.AddDays(-30),
            NotAfter = DateTimeOffset.UtcNow.AddDays(daysUntilExpiry),
            SignatureAlgorithm = algorithm,
            KeyAlgorithm = "RSA",
            KeySize = keySize,
            IsSelfSigned = false,
            StoreLabel = storeLabel,
            StoreName = storeName,
            StoreLocation = storeLocation,
            DaysUntilExpiry = daysUntilExpiry,
            IsExpired = daysUntilExpiry < 0,
        };
    }

    // ─── Expired Certificates ──────────────────────────────────

    [Fact]
    public void AnalyzeCertificates_ExpiredCert_CreatesCriticalFinding()
    {
        var cert = MakeValidCert(daysUntilExpiry: -10);
        cert.IsExpired = true;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Critical && f.Title.Contains("Expired certificate"));
    }

    [Fact]
    public void AnalyzeCertificates_ExpiredCert_IncludesRemovalCommand()
    {
        var cert = MakeValidCert(daysUntilExpiry: -5);
        cert.IsExpired = true;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        var finding = result.Findings.First(f => f.Title.Contains("Expired certificate"));
        Assert.NotNull(finding.FixCommand);
        Assert.Contains("certutil", finding.FixCommand);
    }

    [Fact]
    public void AnalyzeCertificates_ExpiredCert_NotDoubleFlagged()
    {
        // An expired cert with weak algorithm should only be flagged as expired,
        // not additionally for weak algorithm
        var cert = MakeValidCert(daysUntilExpiry: -10, algorithm: "sha1RSA");
        cert.IsExpired = true;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        var criticals = result.Findings.Where(f =>
            f.Severity == Severity.Critical && f.Title.Contains(FormatSubject(cert.Subject))).ToList();
        Assert.Single(criticals); // Only the expired finding, not also weak algo
    }

    // ─── Expiring Soon ─────────────────────────────────────────

    [Fact]
    public void AnalyzeCertificates_ExpiringWithin7Days_CreatesCriticalFinding()
    {
        var cert = MakeValidCert(daysUntilExpiry: 5);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Critical && f.Title.Contains("expiring in 5 day(s)"));
    }

    [Fact]
    public void AnalyzeCertificates_ExpiringWithin30Days_CreatesWarningFinding()
    {
        var cert = MakeValidCert(daysUntilExpiry: 20);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Warning && f.Title.Contains("expiring in 20 day(s)"));
    }

    [Fact]
    public void AnalyzeCertificates_NotExpiringSoon_NoExpiryFindings()
    {
        var cert = MakeValidCert(daysUntilExpiry: 365);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("expiring in"));
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No expired"));
    }

    // ─── Weak Algorithms ───────────────────────────────────────

    [Theory]
    [InlineData("sha1RSA")]
    [InlineData("md5RSA")]
    [InlineData("md2RSA")]
    [InlineData("1.2.840.113549.1.1.5")]
    public void AnalyzeCertificates_WeakAlgorithm_CreatesWarning(string algo)
    {
        var cert = MakeValidCert(algorithm: algo);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Warning && f.Title.Contains("Weak signature algorithm"));
    }

    [Theory]
    [InlineData("sha256RSA")]
    [InlineData("sha384RSA")]
    [InlineData("sha512RSA")]
    public void AnalyzeCertificates_StrongAlgorithm_NoWeakAlgoWarning(string algo)
    {
        var cert = MakeValidCert(algorithm: algo);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("Weak signature algorithm"));
    }

    [Fact]
    public void IsWeakAlgorithm_CaseInsensitive()
    {
        Assert.True(CertificateAudit.IsWeakAlgorithm("SHA1RSA"));
        Assert.True(CertificateAudit.IsWeakAlgorithm("Sha1Rsa"));
        Assert.False(CertificateAudit.IsWeakAlgorithm("sha256RSA"));
    }

    // ─── Weak Key Size ─────────────────────────────────────────

    [Fact]
    public void AnalyzeCertificates_SmallRsaKey_CreatesWarning()
    {
        var cert = MakeValidCert(keySize: 1024);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Warning && f.Title.Contains("Weak RSA key (1024 bits)"));
    }

    [Fact]
    public void AnalyzeCertificates_AdequateRsaKey_NoWeakKeyWarning()
    {
        var cert = MakeValidCert(keySize: 4096);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("Weak RSA key"));
    }

    [Fact]
    public void AnalyzeCertificates_NonRsaKey_NoWeakKeyWarning()
    {
        var cert = MakeValidCert(keySize: 256);
        cert.KeyAlgorithm = "ECC"; // ECC 256 is fine
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("Weak RSA key"));
    }

    // ─── Self-Signed in Trusted Store ──────────────────────────

    [Fact]
    public void AnalyzeCertificates_SelfSignedInTrustedPublishers_CreatesWarning()
    {
        var cert = MakeValidCert(storeName: StoreName.TrustedPublisher, storeLabel: "Trusted Publishers");
        cert.IsSelfSigned = true;
        cert.Issuer = cert.Subject;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Warning && f.Title.Contains("Self-signed certificate in Trusted Publishers"));
    }

    [Fact]
    public void AnalyzeCertificates_SelfSignedInPersonalStore_NoSelfSignedWarning()
    {
        // Self-signed in Personal store is normal (e.g., dev certs)
        var cert = MakeValidCert(storeName: StoreName.My);
        cert.IsSelfSigned = true;
        cert.Issuer = cert.Subject;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("Self-signed certificate in Trusted"));
    }

    // ─── Summary Findings ──────────────────────────────────────

    [Fact]
    public void AnalyzeCertificates_AllClean_ProducesPassAndInfoFindings()
    {
        var certs = new List<CertificateInfo>
        {
            MakeValidCert(subject: "CN=cert1.example.com"),
            MakeValidCert(subject: "CN=cert2.example.com"),
        };
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(certs, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No expired"));
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No weak cryptographic"));
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Info && f.Title.Contains("2 certificates scanned"));
    }

    [Fact]
    public void AnalyzeCertificates_EmptyList_ZeroCountSummaryAndNoVacuousPass()
    {
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo>(), result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Info && f.Title.Contains("0 certificates scanned"));
        // Zero certificates seen earns no all-clear Pass.
        Assert.DoesNotContain(result.Findings, f => f.Severity == Severity.Pass);
    }

    // ─── FormatSubject ─────────────────────────────────────────

    [Theory]
    [InlineData("CN=example.com, O=Example Inc", "example.com")]
    [InlineData("CN=My Certificate", "My Certificate")]
    [InlineData("O=No Common Name", "O=No Common Name")]
    [InlineData("", "(no subject)")]
    [InlineData(null, "(no subject)")]
    public void FormatSubject_ExtractsCommonName(string? subject, string expected)
    {
        var result = CertificateAudit.FormatSubject(subject!);
        Assert.Equal(expected, result);
    }

    [Fact]
    public void FormatSubject_TruncatesLongNames()
    {
        var longCn = "CN=" + new string('A', 100);
        var result = CertificateAudit.FormatSubject(longCn);
        Assert.True(result.Length <= 60);
        Assert.EndsWith("...", result);
    }

    // ─── Configuration ─────────────────────────────────────────

    [Fact]
    public void CustomExpiryThresholds_AreRespected()
    {
        var audit = new CertificateAudit
        {
            ExpiryWarningDays = 60,
            ExpiryCriticalDays = 14
        };

        // 10 days: within custom critical (14) but outside default (7)
        var cert = MakeValidCert(daysUntilExpiry: 10);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Critical && f.Title.Contains("expiring"));
    }

    [Fact]
    public void CustomMinKeySize_IsRespected()
    {
        var audit = new CertificateAudit { MinimumRsaKeySize = 4096 };

        // 2048 is below the custom minimum
        var cert = MakeValidCert(keySize: 2048);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Warning && f.Title.Contains("Weak RSA key (2048 bits)"));
    }

    // ─── Multiple Issues on One Cert ───────────────────────────

    [Fact]
    public void AnalyzeCertificates_MultipleIssues_AllFlagged()
    {
        // Cert with both weak algorithm AND small key — both should be flagged
        var cert = MakeValidCert(algorithm: "sha1RSA", keySize: 1024);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f => f.Title.Contains("Weak signature algorithm"));
        Assert.Contains(result.Findings, f => f.Title.Contains("Weak RSA key"));
    }

    // ─── RunAuditAsync ─────────────────────────────────────────

    [Fact]
    public async Task RunAuditAsync_ReturnsResult()
    {
        var result = await _audit.RunAuditAsync();

        Assert.NotNull(result);
        Assert.Equal("Certificate Audit", result.ModuleName);
        Assert.Equal("Certificates", result.Category);
        Assert.True(result.Success);
        Assert.True(result.EndTime >= result.StartTime);
        // Should have at least the summary Info finding
        Assert.Contains(result.Findings, f => f.Severity == Severity.Info);
    }

    [Fact]
    public async Task RunAuditAsync_SupportsCancellation()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAsync<OperationCanceledException>(
            () => _audit.RunAuditAsync(cts.Token));
    }

    // ─── Module Properties ─────────────────────────────────────

    [Fact]
    public void ModuleProperties_AreSet()
    {
        Assert.Equal("Certificate Audit", _audit.Name);
        Assert.Equal("Certificates", _audit.Category);
        Assert.False(string.IsNullOrEmpty(_audit.Description));
    }

    // ─── Not-Yet-Valid Certificates ───────────────────────────

    [Fact]
    public void AnalyzeCertificates_NotYetValidCert_CreatesWarningFinding()
    {
        var cert = MakeValidCert();
        cert.NotBefore = DateTimeOffset.UtcNow.AddDays(10);
        cert.IsNotYetValid = true;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Warning && f.Title.Contains("not yet valid"));
    }

    [Fact]
    public void AnalyzeCertificates_NotYetValidCert_DoesNotAlsoFlagAsExpiringOrWeak()
    {
        // A not-yet-valid cert with a weak algo should only produce the not-yet-valid
        // finding (we `continue` after it, like the expired-cert path).
        var cert = MakeValidCert(algorithm: "sha1RSA", daysUntilExpiry: 3);
        cert.NotBefore = DateTimeOffset.UtcNow.AddDays(5);
        cert.IsNotYetValid = true;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f => f.Title.Contains("not yet valid"));
        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("Weak signature algorithm"));
        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("Certificate expiring"));
    }

    [Fact]
    public void AnalyzeCertificates_ValidCert_NotFlaggedAsNotYetValid()
    {
        var cert = MakeValidCert();
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("not yet valid"));
    }

    [Fact]
    public void AnalyzeCertificates_WeakAlgo_InterpolatesThumbprintInDescription()
    {
        // Regression: the weak-algorithm description was missing its `$` prefix and
        // emitted the literal "{cert.Thumbprint}" instead of the value.
        var cert = MakeValidCert(algorithm: "sha1RSA");
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        var finding = result.Findings.First(f => f.Title.Contains("Weak signature algorithm"));
        Assert.Contains(cert.Thumbprint, finding.Description);
        Assert.DoesNotContain("{cert.Thumbprint}", finding.Description);
    }

    // ─── Unreadable Stores / Skipped Certificates ──────────────
    // A store that could not be opened must never produce an all-clear
    // Pass, and certificates that could not be parsed must be reported,
    // not silently dropped.

    private static CertificateScanDiagnostics MakeDiagnostics(
        int attempted = 7, int read = 7, int absent = 0, int skipped = 0,
        params (string Label, string Error)[] errors)
    {
        var diagnostics = new CertificateScanDiagnostics
        {
            StoresAttempted = attempted,
            StoresRead = read,
            StoresAbsent = absent,
            SkippedCertificates = skipped,
        };
        diagnostics.StoreErrors.AddRange(errors);
        return diagnostics;
    }

    [Fact]
    public void AnalyzeCertificates_StoreError_WithholdsPassAndWarns()
    {
        var certs = new List<CertificateInfo> { MakeValidCert() };
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };
        var diagnostics = MakeDiagnostics(read: 6,
            errors: ("Trusted Root CAs (Local Machine)", "CryptographicException: Access is denied."));

        _audit.AnalyzeCertificates(certs, result, diagnostics);

        var warning = result.Findings.First(f => f.Title.Contains("could not be checked"));
        Assert.Equal(Severity.Warning, warning.Severity);
        Assert.Contains("Trusted Root CAs (Local Machine)", warning.Description);
        Assert.Contains("Access is denied", warning.Description);
        Assert.DoesNotContain(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No expired"));
        Assert.DoesNotContain(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No weak cryptographic"));
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Info && f.Description.Contains("1 unreadable"));
    }

    [Fact]
    public void AnalyzeCertificates_SkippedCerts_WithholdsPassAndWarns()
    {
        var certs = new List<CertificateInfo> { MakeValidCert() };
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };
        var diagnostics = MakeDiagnostics(skipped: 2);

        _audit.AnalyzeCertificates(certs, result, diagnostics);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Warning && f.Title.Contains("2 certificate(s) could not be read"));
        Assert.DoesNotContain(result.Findings, f => f.Severity == Severity.Pass);
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Info && f.Description.Contains("2 skipped unreadable"));
    }

    [Fact]
    public void AnalyzeCertificates_AbsentStoreOnly_StillPasses()
    {
        // A store that does not exist has nothing to check; it must not
        // be treated as an unreadable store.
        var certs = new List<CertificateInfo> { MakeValidCert() };
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };
        var diagnostics = MakeDiagnostics(read: 6, absent: 1);

        _audit.AnalyzeCertificates(certs, result, diagnostics);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No expired"));
        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("could not be checked"));
    }

    [Fact]
    public void AnalyzeCertificates_KeyUnreadable_InfoAndNoWeakCryptoPass()
    {
        var cert = MakeValidCert();
        cert.KeySize = null;
        cert.KeyAlgorithm = "Unknown";
        cert.KeyUnreadable = true;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result, MakeDiagnostics());

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Info && f.Title.Contains("Public key could not be read for 1"));
        // Expiry was still checked, so the expiry Pass stands...
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No expired"));
        // ...but key strength was not verified, so no weak-crypto Pass.
        Assert.DoesNotContain(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No weak cryptographic"));
        // Unknown is never reported as weak.
        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("Weak RSA key"));
    }

    [Fact]
    public void AnalyzeCertificates_CompleteScan_SummaryReportsStoresRead()
    {
        var certs = new List<CertificateInfo> { MakeValidCert() };
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(certs, result, MakeDiagnostics());

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Info && f.Description.Contains("Read 7 of 7 certificate stores"));
    }

    [Fact]
    public void ScanStoreDetailed_ExistingStore_NoError()
    {
        var outcome = _audit.ScanStoreDetailed(
            StoreName.My, StoreLocation.CurrentUser, "Personal (Current User)");

        Assert.Null(outcome.Error);
        Assert.False(outcome.StoreAbsent);
        Assert.NotNull(outcome.Certificates);
    }

    [Fact]
    public async Task RunAuditAsync_SingleReadableStore_NoUncheckedWarning()
    {
        var audit = new CertificateAudit
        {
            StoresToScan = new List<(StoreName, StoreLocation, string)>
            {
                (StoreName.My, StoreLocation.CurrentUser, "Personal (Current User)"),
            },
        };

        var result = await audit.RunAuditAsync();

        Assert.True(result.Success);
        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("could not be checked"));
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Info && f.Description.Contains("Read 1 of 1 certificate stores"));
    }

    // ─── IsStoreNotFound ───────────────────────────────────────

    private sealed class CryptoExceptionWithHResult : System.Security.Cryptography.CryptographicException
    {
        public CryptoExceptionWithHResult(int hresult) => HResult = hresult;
    }

    [Fact]
    public void IsStoreNotFound_CryptENotFound_True()
    {
        Assert.True(CertificateAudit.IsStoreNotFound(
            new CryptoExceptionWithHResult(unchecked((int)0x80092004))));
    }

    [Fact]
    public void IsStoreNotFound_AccessDenied_False()
    {
        Assert.False(CertificateAudit.IsStoreNotFound(
            new CryptoExceptionWithHResult(unchecked((int)0x80070005))));
    }

    [Fact]
    public void IsStoreNotFound_NonCryptoException_False()
    {
        Assert.False(CertificateAudit.IsStoreNotFound(new InvalidOperationException("nope")));
    }

    // ─── ExtractCertInfo with real certificates ────────────────
    // ExtractCertInfo previously had zero direct tests: every test above
    // hand-builds CertificateInfo, so extraction itself (key size,
    // self-signed detection, expiry flags, validity instants) was
    // unverified. These use real self-signed/CA-issued certificates.

    private static X509Certificate2 CreateSelfSignedRsaCert(
        string subject, int keySize, DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(keySize);
        var request = new CertificateRequest(
            subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(notBefore, notAfter);
    }

    [Fact]
    public void ExtractCertInfo_RsaSelfSigned_ExtractsAllFields()
    {
        var now = DateTimeOffset.UtcNow;
        using var cert = CreateSelfSignedRsaCert(
            "CN=extract.example.com", 2048, now.AddDays(-1), now.AddDays(90));

        var info = _audit.ExtractCertInfo(cert, "Personal (Current User)", StoreName.My);

        Assert.Equal(cert.Subject, info.Subject);
        Assert.Equal(cert.Issuer, info.Issuer);
        Assert.Equal(cert.Thumbprint, info.Thumbprint);
        Assert.True(info.IsSelfSigned);
        Assert.Equal("Personal (Current User)", info.StoreLabel);
        Assert.Equal(StoreName.My, info.StoreName);
        Assert.Equal(2048, info.KeySize);
        Assert.Contains("RSA", info.KeyAlgorithm);
        Assert.Equal("1.2.840.113549.1.1.1", info.KeyAlgorithmOid); // rsaEncryption
        Assert.False(info.KeyUnreadable);
        Assert.Equal("1.2.840.113549.1.1.11", info.SignatureAlgorithmOid); // sha256WithRSAEncryption
        Assert.False(CertificateAudit.IsWeakAlgorithm(info.SignatureAlgorithm));
        Assert.False(info.IsExpired);
        Assert.False(info.IsNotYetValid);
        Assert.InRange(info.DaysUntilExpiry, 89, 90);
        // Validity instants must round-trip to the requested UTC times
        // (certificate encoding keeps second precision).
        Assert.True(Math.Abs((info.NotAfter - now.AddDays(90)).TotalSeconds) < 2);
        Assert.True(Math.Abs((info.NotBefore - now.AddDays(-1)).TotalSeconds) < 2);
        Assert.Equal(cert.NotAfter.ToUniversalTime(), info.NotAfter.UtcDateTime);
        Assert.Equal(cert.NotBefore.ToUniversalTime(), info.NotBefore.UtcDateTime);
    }

    [Fact]
    public void ExtractCertInfo_EcdsaSelfSigned_KeySizeAndNoWeakKeyFinding()
    {
        var now = DateTimeOffset.UtcNow;
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=ecdsa.example.com", ecdsa, HashAlgorithmName.SHA256);
        using var cert = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(90));

        var info = _audit.ExtractCertInfo(cert, "Personal (Current User)", StoreName.My);

        Assert.Equal(256, info.KeySize);
        Assert.NotEqual("Unknown", info.KeyAlgorithm);
        Assert.DoesNotContain("RSA", info.KeyAlgorithm);
        Assert.False(info.KeyUnreadable);
        Assert.Equal("1.2.840.10045.4.3.2", info.SignatureAlgorithmOid); // ecdsa-with-SHA256

        // A 256-bit EC key is strong; it must not trip the RSA minimum.
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };
        _audit.AnalyzeCertificates(new List<CertificateInfo> { info }, result);
        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("Weak RSA key"));
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No weak cryptographic"));
    }

    [Fact]
    public void ExtractCertInfo_SmallRsaKey_AnalyzeFlagsWeakKey()
    {
        var now = DateTimeOffset.UtcNow;
        using var cert = CreateSelfSignedRsaCert(
            "CN=small.example.com", 1024, now.AddDays(-1), now.AddDays(90));

        var info = _audit.ExtractCertInfo(cert, "Personal (Current User)", StoreName.My);

        Assert.Equal(1024, info.KeySize);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };
        _audit.AnalyzeCertificates(new List<CertificateInfo> { info }, result);
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Warning && f.Title.Contains("Weak RSA key (1024 bits)"));
    }

    [Fact]
    public void ExtractCertInfo_ExpiredCert_FlagsExpiredWithNegativeDays()
    {
        var now = DateTimeOffset.UtcNow;
        using var cert = CreateSelfSignedRsaCert(
            "CN=expired.example.com", 2048, now.AddDays(-30), now.AddDays(-1).AddHours(-12));

        var info = _audit.ExtractCertInfo(cert, "Personal (Current User)", StoreName.My);

        Assert.True(info.IsExpired);
        Assert.False(info.IsNotYetValid);
        Assert.Equal(-1, info.DaysUntilExpiry);

        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };
        _audit.AnalyzeCertificates(new List<CertificateInfo> { info }, result);
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Critical && f.Title.Contains("Expired certificate"));
    }

    [Fact]
    public void ExtractCertInfo_NotYetValidCert_FlagsNotYetValid()
    {
        var now = DateTimeOffset.UtcNow;
        using var cert = CreateSelfSignedRsaCert(
            "CN=future.example.com", 2048, now.AddDays(2), now.AddDays(90));

        var info = _audit.ExtractCertInfo(cert, "Personal (Current User)", StoreName.My);

        Assert.True(info.IsNotYetValid);
        Assert.False(info.IsExpired);
    }

    [Fact]
    public void ExtractCertInfo_ExpiringInFiveDays_DaysUntilExpiryIsFive()
    {
        var now = DateTimeOffset.UtcNow;
        using var cert = CreateSelfSignedRsaCert(
            "CN=soon.example.com", 2048, now.AddDays(-1), now.AddDays(5).AddHours(12));

        var info = _audit.ExtractCertInfo(cert, "Personal (Current User)", StoreName.My);

        Assert.Equal(5, info.DaysUntilExpiry);
        Assert.False(info.IsExpired);
    }

    [Fact]
    public void ExtractCertInfo_CaIssuedCert_NotSelfSigned()
    {
        var now = DateTimeOffset.UtcNow;
        using var caRsa = RSA.Create(2048);
        var caRequest = new CertificateRequest(
            "CN=Test CA", caRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(true, false, 0, true));
        using var caCert = caRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(365));

        using var leafRsa = RSA.Create(2048);
        var leafRequest = new CertificateRequest(
            "CN=leaf.example.com", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var leafCert = leafRequest.Create(
            caCert, now.AddDays(-1), now.AddDays(90), new byte[] { 1, 2, 3, 4 });

        var info = _audit.ExtractCertInfo(leafCert, "Personal (Current User)", StoreName.My);

        Assert.False(info.IsSelfSigned);
        Assert.Contains("Test CA", info.Issuer);
        Assert.Contains("leaf.example.com", info.Subject);
    }

    // ─── Validity-time conversion (UTC mislabel regression) ────
    // X509Certificate2 validity times are local wall clock. Labeling
    // them with a zero offset shifted the instant by the host offset.
    // CI runs in UTC, where that bug is invisible, so the conversion
    // takes the zone explicitly and is pinned here with fixed zones.

    [Fact]
    public void FromCertificateLocalTime_NegativeOffset_ShiftsUtcForward()
    {
        var zone = TimeZoneInfo.CreateCustomTimeZone(
            "TestUTC-8", TimeSpan.FromHours(-8), "TestUTC-8", "TestUTC-8");

        var converted = CertificateAudit.FromCertificateLocalTime(
            new DateTime(2026, 12, 21, 12, 0, 0), zone);

        Assert.Equal(TimeSpan.FromHours(-8), converted.Offset);
        Assert.Equal(
            new DateTime(2026, 12, 21, 20, 0, 0, DateTimeKind.Utc), converted.UtcDateTime);
    }

    [Fact]
    public void FromCertificateLocalTime_PositiveOffset_CrossesDateBackwards()
    {
        var zone = TimeZoneInfo.CreateCustomTimeZone(
            "TestUTC+14", TimeSpan.FromHours(14), "TestUTC+14", "TestUTC+14");

        var converted = CertificateAudit.FromCertificateLocalTime(
            new DateTime(2027, 1, 1, 1, 0, 0), zone);

        Assert.Equal(TimeSpan.FromHours(14), converted.Offset);
        Assert.Equal(
            new DateTime(2026, 12, 31, 11, 0, 0, DateTimeKind.Utc), converted.UtcDateTime);
    }

    // ─── Weak algorithms beyond RSA ────────────────────────────

    [Theory]
    [InlineData("sha1ECDSA")]
    [InlineData("sha1DSA")]
    [InlineData("1.2.840.10045.4.1")] // ecdsa-with-SHA1
    [InlineData("1.2.840.10040.4.3")] // dsaWithSha1
    [InlineData("1.3.14.3.2.29")]     // sha1WithRSAEncryption (OIW)
    public void IsWeakAlgorithm_NonRsaWeakAlgorithms_True(string algorithm)
    {
        Assert.True(CertificateAudit.IsWeakAlgorithm(algorithm));
    }

    [Theory]
    [InlineData("sha256ECDSA")]
    [InlineData("1.2.840.10045.4.3.2")] // ecdsa-with-SHA256
    [InlineData("")]
    [InlineData("   ")]
    public void IsWeakAlgorithm_StrongOrEmpty_False(string algorithm)
    {
        Assert.False(CertificateAudit.IsWeakAlgorithm(algorithm));
    }

    [Fact]
    public void AnalyzeCertificates_WeakOidBehindUnknownFriendlyName_CreatesWarning()
    {
        // Friendly names vary by platform; a weak OID must be caught
        // even when the friendly name is not in the known set.
        var cert = MakeValidCert(algorithm: "customFriendlyName");
        cert.SignatureAlgorithmOid = "1.2.840.10045.4.1"; // ecdsa-with-SHA1
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Warning && f.Title.Contains("Weak signature algorithm"));
    }

    // ─── Boundary values ───────────────────────────────────────

    [Theory]
    [InlineData(7, Severity.Critical)]
    [InlineData(8, Severity.Warning)]
    [InlineData(30, Severity.Warning)]
    public void AnalyzeCertificates_ExpiryBoundaries_SeverityAtThreshold(
        int daysUntilExpiry, Severity expected)
    {
        var cert = MakeValidCert(daysUntilExpiry: daysUntilExpiry);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == expected && f.Title.Contains($"expiring in {daysUntilExpiry} day(s)"));
    }

    [Fact]
    public void AnalyzeCertificates_ExpiringIn31Days_NoExpiryFinding()
    {
        var cert = MakeValidCert(daysUntilExpiry: 31);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("expiring in"));
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No expired"));
    }

    [Theory]
    [InlineData(2047, true)]
    [InlineData(2048, false)]
    public void AnalyzeCertificates_RsaKeySizeBoundary(int keySize, bool expectWarning)
    {
        var cert = MakeValidCert(keySize: keySize);
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Equal(expectWarning,
            result.Findings.Any(f => f.Title.Contains("Weak RSA key")));
    }

    [Fact]
    public void FormatSubject_Exactly60Chars_NotTruncated()
    {
        var cn = new string('A', 60);
        Assert.Equal(cn, CertificateAudit.FormatSubject("CN=" + cn));
    }

    [Fact]
    public void FormatSubject_61Chars_TruncatesTo60WithEllipsis()
    {
        var result = CertificateAudit.FormatSubject("CN=" + new string('A', 61));
        Assert.Equal(new string('A', 57) + "...", result);
    }

    [Fact]
    public void FormatSubject_WhitespaceOnly_NoSubject()
    {
        Assert.Equal("(no subject)", CertificateAudit.FormatSubject("   "));
    }

    [Fact]
    public void FormatSubject_CommonNameWithPadding_Trimmed()
    {
        Assert.Equal("spaced.example.com",
            CertificateAudit.FormatSubject("CN=  spaced.example.com  , O=Example Inc"));
    }

    [Fact]
    public void AnalyzeCertificates_SelfSignedInRootStore_NoSelfSignedWarning()
    {
        // Root CAs are self-signed by design; only Trusted Publishers
        // self-signed certificates are flagged.
        var cert = MakeValidCert(storeName: StoreName.Root, storeLabel: "Trusted Root CAs");
        cert.IsSelfSigned = true;
        cert.Issuer = cert.Subject;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f => f.Title.Contains("Self-signed certificate"));
    }

    [Fact]
    public void AnalyzeCertificates_MixedIssues_SummaryCountersExact()
    {
        var expired = MakeValidCert(subject: "CN=expired.example.com", daysUntilExpiry: -3, algorithm: "sha1RSA");
        expired.IsExpired = true;
        var expiring = MakeValidCert(subject: "CN=expiring.example.com", daysUntilExpiry: 10);
        var weakAlgo = MakeValidCert(subject: "CN=weakalgo.example.com", algorithm: "sha1RSA");
        var weakKey = MakeValidCert(subject: "CN=weakkey.example.com", keySize: 1024);
        var notYetValid = MakeValidCert(subject: "CN=future.example.com");
        notYetValid.IsNotYetValid = true;
        var selfSigned = MakeValidCert(
            subject: "CN=publisher.example.com",
            storeName: StoreName.TrustedPublisher,
            storeLabel: "Trusted Publishers");
        selfSigned.IsSelfSigned = true;
        var clean = MakeValidCert(subject: "CN=clean.example.com");

        var certs = new List<CertificateInfo>
        {
            expired, expiring, weakAlgo, weakKey, notYetValid, selfSigned, clean,
        };
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(certs, result);

        var summary = result.Findings.First(f => f.Title.Contains("7 certificates scanned"));
        Assert.Contains(
            "Found: 1 expired, 1 expiring soon, 1 weak algorithms, 1 weak keys, " +
            "1 not-yet-valid, 1 self-signed in trusted stores, " +
            "0 skipped unreadable, 0 with unreadable keys.",
            summary.Description);
    }

    // ─── Pass honesty vs skipped checks ────────────────────────
    // Expired / not-yet-valid certificates skip the weak checks, so
    // they must also withhold the all-clear Pass findings.

    [Fact]
    public void AnalyzeCertificates_LoneExpiredWeakCert_NoWeakCryptoPass()
    {
        var cert = MakeValidCert(daysUntilExpiry: -10, algorithm: "sha1RSA");
        cert.IsExpired = true;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No weak cryptographic"));
    }

    [Fact]
    public void AnalyzeCertificates_NotYetValidCert_NoExpiryPass()
    {
        var cert = MakeValidCert();
        cert.IsNotYetValid = true;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.DoesNotContain(result.Findings, f => f.Severity == Severity.Pass);
    }

    [Fact]
    public void AnalyzeCertificates_UnknownSignatureAlgorithm_InfoAndNoWeakCryptoPass()
    {
        var cert = MakeValidCert(algorithm: "Unknown");
        cert.SignatureAlgorithmOid = "";
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Info && f.Title.Contains("Signature algorithm could not be read for 1"));
        Assert.DoesNotContain(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No weak cryptographic"));
        // Expiry was still checked, so the expiry Pass stands.
        Assert.Contains(result.Findings, f =>
            f.Severity == Severity.Pass && f.Title.Contains("No expired"));
    }

    [Fact]
    public void AnalyzeCertificates_WeakOidWarning_DescriptionNamesOid()
    {
        var cert = MakeValidCert(algorithm: "customFriendlyName");
        cert.SignatureAlgorithmOid = "1.2.840.10045.4.1";
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        var finding = result.Findings.First(f => f.Title.Contains("Weak signature algorithm"));
        Assert.Contains("1.2.840.10045.4.1", finding.Description);
    }

    // ─── Weak-key gate by OID ──────────────────────────────────

    [Fact]
    public void AnalyzeCertificates_RsaOidWithoutFriendlyName_SmallKeyStillFlagged()
    {
        // When the friendly name is unavailable the stored key algorithm
        // is the OID itself, which does not contain "RSA".
        var cert = MakeValidCert(keySize: 1024);
        cert.KeyAlgorithm = "1.2.840.113549.1.1.1";
        cert.KeyAlgorithmOid = "1.2.840.113549.1.1.1";
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        Assert.Contains(result.Findings, f => f.Title.Contains("Weak RSA key (1024 bits)"));
    }

    // ─── Delete command targets the right store ───────────────

    [Fact]
    public void BuildDeleteCommand_CurrentUserPersonal_IncludesUserFlag()
    {
        var cert = MakeValidCert();
        cert.Thumbprint = "ABC123";

        Assert.Equal(
            "certutil -user -delstore \"My\" \"ABC123\"",
            CertificateAudit.BuildDeleteCommand(cert));
    }

    [Fact]
    public void BuildDeleteCommand_LocalMachineIntermediate_UsesCaStoreName()
    {
        var cert = MakeValidCert(
            storeName: StoreName.CertificateAuthority,
            storeLocation: StoreLocation.LocalMachine);
        cert.Thumbprint = "ABC123";

        Assert.Equal(
            "certutil -delstore \"CA\" \"ABC123\"",
            CertificateAudit.BuildDeleteCommand(cert));
    }

    [Fact]
    public void AnalyzeCertificates_ExpiredCurrentUserCert_FixCommandHasUserFlag()
    {
        var cert = MakeValidCert(daysUntilExpiry: -5);
        cert.IsExpired = true;
        var result = new AuditResult { ModuleName = "Certificate Audit", Category = "Certificates" };

        _audit.AnalyzeCertificates(new List<CertificateInfo> { cert }, result);

        var finding = result.Findings.First(f => f.Title.Contains("Expired certificate"));
        Assert.Contains("-user -delstore \"My\"", finding.FixCommand);
    }

    // ─── Default store coverage ────────────────────────────────

    [Fact]
    public void DefaultStoresToScan_CoversBothTrustedPublisherLocations()
    {
        // The CurrentUser Trusted Publishers store is the one a
        // non-admin user (or malware running as them) can poison;
        // it must be scanned, not just the machine store.
        var stores = new CertificateAudit().StoresToScan;

        Assert.Equal(8, stores.Count);
        Assert.Contains(stores, s =>
            s.Store == StoreName.TrustedPublisher && s.Location == StoreLocation.CurrentUser);
        Assert.Contains(stores, s =>
            s.Store == StoreName.TrustedPublisher && s.Location == StoreLocation.LocalMachine);
        Assert.Equal(stores.Count, stores.Select(s => s.Label).Distinct().Count());
    }

    // ─── Conversion under a DST-observing zone ─────────────────

    [Fact]
    public void FromCertificateLocalTime_DstZone_WinterAndSummerOffsetsDiffer()
    {
        var zone = TimeZoneInfo.FindSystemTimeZoneById("Eastern Standard Time");

        var winter = CertificateAudit.FromCertificateLocalTime(
            new DateTime(2026, 1, 15, 12, 0, 0, DateTimeKind.Local), zone);
        var summer = CertificateAudit.FromCertificateLocalTime(
            new DateTime(2026, 7, 15, 12, 0, 0, DateTimeKind.Local), zone);

        Assert.Equal(TimeSpan.FromHours(-5), winter.Offset);
        Assert.Equal(TimeSpan.FromHours(-4), summer.Offset);
    }
}
