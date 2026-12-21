using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using WinSentinel.Core.Interfaces;
using WinSentinel.Core.Models;

namespace WinSentinel.Core.Audits;

/// <summary>
/// Audits the Windows certificate stores for security issues including
/// expired certificates, soon-to-expire certificates, not-yet-valid
/// certificates, weak signature algorithms, weak RSA keys, and
/// self-signed certificates in the Trusted Publishers stores.
/// </summary>
public class CertificateAudit : IAuditModule
{
    public string Name => "Certificate Audit";
    public string Category => "Certificates";
    public string Description => "Checks Windows certificate stores for expired, weak, or untrusted certificates.";

    /// <summary>
    /// Days before expiry to raise a warning. Defaults to 30.
    /// </summary>
    public int ExpiryWarningDays { get; set; } = 30;

    /// <summary>
    /// Days before expiry to raise a critical alert. Defaults to 7.
    /// </summary>
    public int ExpiryCriticalDays { get; set; } = 7;

    /// <summary>
    /// Minimum acceptable RSA key size in bits. Defaults to 2048.
    /// </summary>
    public int MinimumRsaKeySize { get; set; } = 2048;

    /// <summary>
    /// Signature algorithms considered weak or deprecated.
    /// </summary>
    public static readonly HashSet<string> WeakAlgorithms = new(StringComparer.OrdinalIgnoreCase)
    {
        "sha1RSA", "md5RSA", "md2RSA", "sha1ECDSA", "sha1DSA",
        "1.2.840.113549.1.1.5",  // sha1WithRSAEncryption OID
        "1.2.840.113549.1.1.4",  // md5WithRSAEncryption OID
        "1.2.840.113549.1.1.2",  // md2WithRSAEncryption OID
        "1.3.14.3.2.29",         // sha1WithRSAEncryption OID (OIW)
        "1.2.840.10045.4.1",     // ecdsa-with-SHA1 OID
        "1.2.840.10040.4.3",     // dsaWithSha1 OID
    };

    /// <summary>
    /// Certificate stores to scan. Can be overridden for testing.
    /// </summary>
    public IReadOnlyList<(StoreName Store, StoreLocation Location, string Label)> StoresToScan { get; set; } =
        new List<(StoreName, StoreLocation, string)>
        {
            (StoreName.My, StoreLocation.CurrentUser, "Personal (Current User)"),
            (StoreName.My, StoreLocation.LocalMachine, "Personal (Local Machine)"),
            (StoreName.Root, StoreLocation.CurrentUser, "Trusted Root CAs (Current User)"),
            (StoreName.Root, StoreLocation.LocalMachine, "Trusted Root CAs (Local Machine)"),
            (StoreName.CertificateAuthority, StoreLocation.CurrentUser, "Intermediate CAs (Current User)"),
            (StoreName.CertificateAuthority, StoreLocation.LocalMachine, "Intermediate CAs (Local Machine)"),
            (StoreName.TrustedPublisher, StoreLocation.CurrentUser, "Trusted Publishers (Current User)"),
            (StoreName.TrustedPublisher, StoreLocation.LocalMachine, "Trusted Publishers (Local Machine)"),
        };

    public Task<AuditResult> RunAuditAsync(CancellationToken cancellationToken = default)
    {
        var result = new AuditResult
        {
            ModuleName = Name,
            Category = Category,
            StartTime = DateTimeOffset.UtcNow
        };

        try
        {
            var allCerts = new List<CertificateInfo>();
            var diagnostics = new CertificateScanDiagnostics
            {
                StoresAttempted = StoresToScan.Count,
            };

            foreach (var (storeName, location, label) in StoresToScan)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var outcome = ScanStoreDetailed(storeName, location, label);
                allCerts.AddRange(outcome.Certificates);
                diagnostics.SkippedCertificates += outcome.SkippedCertificates;

                if (outcome.Error is not null)
                {
                    diagnostics.StoreErrors.Add((label, outcome.Error));
                }
                else if (outcome.StoreAbsent)
                {
                    diagnostics.StoresAbsent++;
                }
                else
                {
                    diagnostics.StoresRead++;
                }
            }

            AnalyzeCertificates(allCerts, result, diagnostics);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            result.Success = false;
            result.Error = ex.Message;
        }

        result.EndTime = DateTimeOffset.UtcNow;
        return Task.FromResult(result);
    }

    /// <summary>
    /// Scans a single certificate store and extracts certificate metadata.
    /// Kept for API compatibility: returns an empty list when the store
    /// cannot be opened. Callers that need to distinguish "store empty"
    /// from "store unreadable" should use <see cref="RunAuditAsync"/>,
    /// which surfaces unreadable stores as findings.
    /// </summary>
    public List<CertificateInfo> ScanStore(StoreName storeName, StoreLocation location, string label)
    {
        return ScanStoreDetailed(storeName, location, label).Certificates;
    }

    /// <summary>
    /// Scans a single certificate store, reporting read failures instead of
    /// swallowing them. A store that does not exist is reported as absent
    /// (nothing to check); a store that exists but cannot be opened is an
    /// error. Certificates that cannot be parsed are counted, not silently
    /// dropped, so the analysis can qualify its all-clear findings.
    /// </summary>
    internal StoreScanOutcome ScanStoreDetailed(StoreName storeName, StoreLocation location, string label)
    {
        var outcome = new StoreScanOutcome();

        try
        {
            using var store = new X509Store(storeName, location);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);

            foreach (var cert in store.Certificates)
            {
                try
                {
                    outcome.Certificates.Add(ExtractCertInfo(cert, label, storeName, location));
                }
                catch
                {
                    // Malformed or unreadable certificate — counted so the
                    // analysis can report it instead of pretending the
                    // store was fully checked.
                    outcome.SkippedCertificates++;
                }
                finally
                {
                    cert.Dispose();
                }
            }
        }
        catch (Exception ex) when (IsStoreNotFound(ex))
        {
            outcome.StoreAbsent = true;
        }
        catch (Exception ex)
        {
            outcome.Error = $"{ex.GetType().Name}: {ex.Message}";
        }

        return outcome;
    }

    /// <summary>
    /// True when a store-open failure means the store does not exist
    /// (CRYPT_E_NOT_FOUND, 0x80092004) rather than that it exists but
    /// could not be read (access denied, corruption, provider failure).
    /// An absent store has nothing to check; an unreadable store must be
    /// reported, never folded into an all-clear.
    /// </summary>
    internal static bool IsStoreNotFound(Exception ex)
    {
        return ex is CryptographicException crypto
            && crypto.HResult == unchecked((int)0x80092004);
    }

    /// <summary>
    /// Extracts relevant metadata from an X509Certificate2 instance.
    /// </summary>
    public CertificateInfo ExtractCertInfo(X509Certificate2 cert, string storeLabel, StoreName storeName)
    {
        return ExtractCertInfo(cert, storeLabel, storeName, null);
    }

    internal CertificateInfo ExtractCertInfo(
        X509Certificate2 cert, string storeLabel, StoreName storeName, StoreLocation? storeLocation)
    {
        var now = DateTimeOffset.UtcNow;
        int? keySize = null;
        string? keyAlgorithm = null;
        string keyAlgorithmOid = "";
        bool keyUnreadable = false;

        try
        {
            var pubKey = cert.PublicKey;
            keyAlgorithm = pubKey.Oid.FriendlyName ?? pubKey.Oid.Value;
            keyAlgorithmOid = pubKey.Oid.Value ?? "";

            using var rsa = cert.GetRSAPublicKey();
            if (rsa is not null)
            {
                keySize = rsa.KeySize;
            }
            else
            {
                using var ecdsa = cert.GetECDsaPublicKey();
                if (ecdsa is not null)
                {
                    keySize = ecdsa.KeySize;
                }
                else
                {
                    using var dsa = cert.GetDSAPublicKey();
                    if (dsa is not null)
                        keySize = dsa.KeySize;
                }
            }
        }
        catch
        {
            // Key extraction may fail for some certificate types. Recorded
            // as unknown so the weak-key check is visibly skipped for this
            // certificate instead of silently passing it.
            keyUnreadable = true;
        }

        if (keySize is null)
        {
            // No key material readable through the RSA/ECDsa/DSA APIs
            // (unsupported key type or unreadable key). Unknown is not
            // weak, but it is also not verified-strong.
            keyUnreadable = true;
        }

        return new CertificateInfo
        {
            Subject = cert.Subject,
            Issuer = cert.Issuer,
            Thumbprint = cert.Thumbprint,
            NotBefore = FromCertificateLocalTime(cert.NotBefore, TimeZoneInfo.Local),
            NotAfter = FromCertificateLocalTime(cert.NotAfter, TimeZoneInfo.Local),
            SignatureAlgorithm = cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value ?? "Unknown",
            SignatureAlgorithmOid = cert.SignatureAlgorithm.Value ?? "",
            KeyAlgorithm = keyAlgorithm ?? "Unknown",
            KeyAlgorithmOid = keyAlgorithmOid,
            KeySize = keySize,
            KeyUnreadable = keyUnreadable,
            IsSelfSigned = cert.Subject == cert.Issuer,
            StoreLabel = storeLabel,
            StoreName = storeName,
            StoreLocation = storeLocation,
            DaysUntilExpiry = (int)(cert.NotAfter.ToUniversalTime() - now.UtcDateTime).TotalDays,
            IsExpired = now.UtcDateTime > cert.NotAfter.ToUniversalTime(),
            IsNotYetValid = now.UtcDateTime < cert.NotBefore.ToUniversalTime(),
        };
    }

    /// <summary>
    /// Converts a certificate validity time to a <see cref="DateTimeOffset"/>.
    /// <see cref="X509Certificate2.NotBefore"/>/<see cref="X509Certificate2.NotAfter"/>
    /// are local wall-clock times; labeling them with a zero offset shifts
    /// the instant by the host's UTC offset, so displayed dates can be off
    /// by a day outside UTC. The zone is a parameter so the conversion is
    /// testable on UTC hosts (CI), where the mislabel is invisible;
    /// production passes <see cref="TimeZoneInfo.Local"/>.
    /// </summary>
    internal static DateTimeOffset FromCertificateLocalTime(DateTime localTime, TimeZoneInfo zone)
    {
        var wallClock = DateTime.SpecifyKind(localTime, DateTimeKind.Unspecified);
        return new DateTimeOffset(wallClock, zone.GetUtcOffset(wallClock));
    }

    /// <summary>
    /// Analyzes collected certificate metadata and produces findings.
    /// Assumes every configured store was read; used by callers that
    /// supply certificate metadata directly.
    /// </summary>
    public void AnalyzeCertificates(List<CertificateInfo> certs, AuditResult result)
    {
        AnalyzeCertificates(certs, result, new CertificateScanDiagnostics
        {
            StoresAttempted = StoresToScan.Count,
            StoresRead = StoresToScan.Count,
        });
    }

    /// <summary>
    /// Analyzes collected certificate metadata and produces findings,
    /// qualifying the all-clear summary findings with what the scan
    /// actually managed to read. When a store could not be opened, or
    /// certificates in it could not be parsed, the Pass findings are
    /// withheld and a Warning names the gap — a store that was never
    /// read must not produce an all-clear.
    /// </summary>
    internal void AnalyzeCertificates(List<CertificateInfo> certs, AuditResult result, CertificateScanDiagnostics diagnostics)
    {
        int expired = 0, expiringSoon = 0, weakAlgo = 0, weakKey = 0;
        int selfSignedInTrust = 0, totalScanned = 0, notYetValid = 0, keyUnreadable = 0;
        int algorithmUnreadable = 0;

        foreach (var cert in certs)
        {
            totalScanned++;
            if (cert.KeyUnreadable)
                keyUnreadable++;
            if (cert.SignatureAlgorithm == "Unknown" && string.IsNullOrEmpty(cert.SignatureAlgorithmOid))
                algorithmUnreadable++;

            // 1. Expired certificates
            if (cert.IsExpired)
            {
                expired++;
                result.Findings.Add(Finding.Critical(
                    $"Expired certificate: {FormatSubject(cert.Subject)}",
                    $"Certificate in '{cert.StoreLabel}' expired {Math.Abs(cert.DaysUntilExpiry)} days ago " +
                    $"(expired {cert.NotAfter:yyyy-MM-dd}). Thumbprint: {cert.Thumbprint}.",
                    Category,
                    "Remove the expired certificate from the store or renew it.",
                    BuildDeleteCommand(cert)));
                continue; // Don't double-flag expired certs for other issues
            }

            // 1b. Not-yet-valid certificate (NotBefore in the future).
            // Signals clock skew, a mis-issued cert, or a backdated/forged cert
            // planted ahead of time. Windows will reject it until NotBefore.
            if (cert.IsNotYetValid)
            {
                notYetValid++;
                result.Findings.Add(Finding.Warning(
                    $"Certificate not yet valid: {FormatSubject(cert.Subject)}",
                    $"Certificate in '{cert.StoreLabel}' is not valid until {cert.NotBefore:yyyy-MM-dd} " +
                    $"and will be rejected until then. This can indicate system clock skew or a " +
                    $"mis-issued/backdated certificate. Thumbprint: {cert.Thumbprint}.",
                    Category,
                    "Verify the system clock is correct. If the clock is right, investigate why this " +
                    "certificate was issued with a future start date and remove it if unexpected."));
                continue; // Not-yet-valid certs can't be meaningfully checked for expiry/algo yet
            }

            // 2. Expiring soon (critical: within 7 days)
            if (cert.DaysUntilExpiry <= ExpiryCriticalDays)
            {
                expiringSoon++;
                result.Findings.Add(Finding.Critical(
                    $"Certificate expiring in {cert.DaysUntilExpiry} day(s): {FormatSubject(cert.Subject)}",
                    $"Certificate in '{cert.StoreLabel}' expires {cert.NotAfter:yyyy-MM-dd} " +
                    $"({cert.DaysUntilExpiry} days remaining). Thumbprint: {cert.Thumbprint}.",
                    Category,
                    "Renew or replace this certificate immediately."));
            }
            // Warning: within 30 days
            else if (cert.DaysUntilExpiry <= ExpiryWarningDays)
            {
                expiringSoon++;
                result.Findings.Add(Finding.Warning(
                    $"Certificate expiring in {cert.DaysUntilExpiry} day(s): {FormatSubject(cert.Subject)}",
                    $"Certificate in '{cert.StoreLabel}' expires {cert.NotAfter:yyyy-MM-dd} " +
                    $"({cert.DaysUntilExpiry} days remaining). Thumbprint: {cert.Thumbprint}.",
                    Category,
                    "Plan to renew or replace this certificate before it expires."));
            }

            // 3. Weak signature algorithm. Both the friendly name and the
            // OID are checked: friendly names vary by platform, and an
            // unrecognized friendly name must not hide a weak OID.
            if (IsWeakAlgorithm(cert.SignatureAlgorithm) || IsWeakAlgorithm(cert.SignatureAlgorithmOid))
            {
                weakAlgo++;
                var algorithmDisplay = string.IsNullOrEmpty(cert.SignatureAlgorithmOid)
                    || cert.SignatureAlgorithmOid == cert.SignatureAlgorithm
                    ? cert.SignatureAlgorithm
                    : $"{cert.SignatureAlgorithm} ({cert.SignatureAlgorithmOid})";
                result.Findings.Add(Finding.Warning(
                    $"Weak signature algorithm: {FormatSubject(cert.Subject)}",
                    $"Certificate in '{cert.StoreLabel}' uses {algorithmDisplay} which is " +
                    $"considered cryptographically weak. Thumbprint: {cert.Thumbprint}.",
                    Category,
                    "Replace with a certificate using SHA-256 or stronger signature algorithm."));
            }

            // 4. Small RSA key size. RSA-ness is decided by OID as well as
            // the friendly name: when the friendly name is unavailable the
            // stored name is the OID itself, which does not contain "RSA".
            if (IsRsaKey(cert)
                && cert.KeySize.HasValue && cert.KeySize.Value < MinimumRsaKeySize)
            {
                weakKey++;
                result.Findings.Add(Finding.Warning(
                    $"Weak RSA key ({cert.KeySize} bits): {FormatSubject(cert.Subject)}",
                    $"Certificate in '{cert.StoreLabel}' has a {cert.KeySize}-bit RSA key. " +
                    $"Minimum recommended is {MinimumRsaKeySize} bits. Thumbprint: {cert.Thumbprint}.",
                    Category,
                    $"Replace with a certificate using at least {MinimumRsaKeySize}-bit RSA or ECC key."));
            }

            // 5. Self-signed certificate in a trusted store
            if (cert.IsSelfSigned && cert.StoreName == System.Security.Cryptography.X509Certificates.StoreName.TrustedPublisher)
            {
                selfSignedInTrust++;
                result.Findings.Add(Finding.Warning(
                    $"Self-signed certificate in Trusted Publishers: {FormatSubject(cert.Subject)}",
                    $"A self-signed certificate was found in the Trusted Publishers store. " +
                    $"This could allow unsigned or malicious code to be treated as trusted. " +
                    $"Thumbprint: {cert.Thumbprint}.",
                    Category,
                    "Verify this certificate is intentional. Remove if not recognized."));
            }
        }

        // Summary findings. The all-clear Pass findings are only honest
        // when every store was actually read and every certificate in it
        // parsed; otherwise the gap is reported instead of an all-clear.
        bool scanComplete = diagnostics.StoreErrors.Count == 0 && diagnostics.SkippedCertificates == 0;

        if (diagnostics.StoreErrors.Count > 0)
        {
            var detail = string.Join("; ",
                diagnostics.StoreErrors.Select(e => $"'{e.Label}' ({e.Error})"));
            result.Findings.Add(Finding.Warning(
                "Some certificate stores could not be checked",
                $"{diagnostics.StoreErrors.Count} of {diagnostics.StoresAttempted} certificate stores " +
                $"could not be opened, so their certificates were not audited: {detail}. " +
                $"Certificates in those stores may include expired, weak, or untrusted entries " +
                $"that this audit did not see.",
                Category,
                "Re-run the audit with sufficient privileges to read every store, or inspect " +
                "the listed stores manually (certlm.msc / certutil -store)."));
        }

        if (diagnostics.SkippedCertificates > 0)
        {
            result.Findings.Add(Finding.Warning(
                $"{diagnostics.SkippedCertificates} certificate(s) could not be read and were skipped",
                $"{diagnostics.SkippedCertificates} certificate(s) in the scanned stores could not " +
                $"be parsed and were excluded from this audit. A malformed certificate in a trust " +
                $"store is itself worth investigating.",
                Category,
                "Inspect the stores with certlm.msc or 'certutil -store' to identify and remove " +
                "the unreadable certificates."));
        }

        if (keyUnreadable > 0)
        {
            result.Findings.Add(Finding.Info(
                $"Public key could not be read for {keyUnreadable} certificate(s)",
                $"The public key of {keyUnreadable} certificate(s) could not be read through the " +
                $"RSA/ECDsa/DSA APIs, so the weak-key check was skipped for them. Their signature " +
                $"algorithms and expiry were still checked.",
                Category));
        }

        if (algorithmUnreadable > 0)
        {
            result.Findings.Add(Finding.Info(
                $"Signature algorithm could not be read for {algorithmUnreadable} certificate(s)",
                $"The signature algorithm of {algorithmUnreadable} certificate(s) could not be " +
                $"read, so the weak-algorithm check was skipped for them. Unknown is not " +
                $"treated as acceptable.",
                Category));
        }

        // Expired and not-yet-valid certificates skip the weak-algorithm
        // and weak-key checks (continue above), so their presence also
        // withholds the weak-crypto Pass: "all scanned certificates use
        // acceptable algorithms" would be false for an expired SHA-1
        // certificate that was never weak-checked. A scan that saw zero
        // certificates earns no Pass either — the summary Info reports
        // the zero count instead of a vacuous all-clear.
        if (scanComplete && totalScanned > 0 && expired == 0 && expiringSoon == 0 && notYetValid == 0)
        {
            result.Findings.Add(Finding.Pass(
                "No expired or expiring certificates",
                $"All {totalScanned} certificates across all stores are valid and not expiring within {ExpiryWarningDays} days.",
                Category));
        }

        if (scanComplete && totalScanned > 0 && weakAlgo == 0 && weakKey == 0
            && keyUnreadable == 0 && algorithmUnreadable == 0
            && expired == 0 && notYetValid == 0)
        {
            result.Findings.Add(Finding.Pass(
                "No weak cryptographic algorithms detected",
                $"All scanned certificates use acceptable signature algorithms and key sizes.",
                Category));
        }

        result.Findings.Add(Finding.Info(
            $"Certificate store summary: {totalScanned} certificates scanned",
            $"Read {diagnostics.StoresRead} of {diagnostics.StoresAttempted} certificate stores " +
            $"({diagnostics.StoresAbsent} not present, {diagnostics.StoreErrors.Count} unreadable). " +
            $"Found: {expired} expired, {expiringSoon} expiring soon, " +
            $"{weakAlgo} weak algorithms, {weakKey} weak keys, " +
            $"{notYetValid} not-yet-valid, " +
            $"{selfSignedInTrust} self-signed in trusted stores, " +
            $"{diagnostics.SkippedCertificates} skipped unreadable, " +
            $"{keyUnreadable} with unreadable keys.",
            Category));
    }

    /// <summary>
    /// Checks whether a signature algorithm is considered weak.
    /// </summary>
    public static bool IsWeakAlgorithm(string algorithm)
    {
        return !string.IsNullOrWhiteSpace(algorithm) && WeakAlgorithms.Contains(algorithm);
    }

    /// <summary>
    /// Formats a certificate subject for display, extracting the CN if present.
    /// </summary>
    public static string FormatSubject(string subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
            return "(no subject)";

        // Extract CN= value
        var cnStart = subject.IndexOf("CN=", StringComparison.OrdinalIgnoreCase);
        if (cnStart < 0) return Truncate(subject, 60);

        var valueStart = cnStart + 3;
        var end = subject.IndexOf(',', valueStart);
        var cn = end >= 0 ? subject[valueStart..end] : subject[valueStart..];
        return Truncate(cn.Trim(), 60);
    }

    /// <summary>
    /// True when the certificate's public key is RSA, decided by the key
    /// algorithm OID (rsaEncryption) as well as the friendly name, so a
    /// missing friendly name cannot exempt a small RSA key from the
    /// weak-key check.
    /// </summary>
    internal static bool IsRsaKey(CertificateInfo cert)
    {
        return cert.KeyAlgorithmOid == "1.2.840.113549.1.1.1"
            || cert.KeyAlgorithm?.Contains("RSA", StringComparison.OrdinalIgnoreCase) == true;
    }

    /// <summary>
    /// Builds the certutil command that deletes this certificate from the
    /// store it was actually found in: CurrentUser stores need -user
    /// (certutil defaults to the machine store), and certutil names the
    /// intermediate store "CA", not the enum name CertificateAuthority.
    /// </summary>
    internal static string BuildDeleteCommand(CertificateInfo cert)
    {
        var store = cert.StoreName == StoreName.CertificateAuthority
            ? "CA"
            : cert.StoreName.ToString();
        var userFlag = cert.StoreLocation == StoreLocation.CurrentUser ? "-user " : "";
        return $"certutil {userFlag}-delstore \"{store}\" \"{cert.Thumbprint}\"";
    }

    private static string Truncate(string value, int maxLength)
    {
        return value.Length <= maxLength ? value : value[..(maxLength - 3)] + "...";
    }

    /// <summary>
    /// Metadata extracted from a certificate for analysis.
    /// </summary>
    public class CertificateInfo
    {
        public string Subject { get; set; } = "";
        public string Issuer { get; set; } = "";
        public string Thumbprint { get; set; } = "";
        public DateTimeOffset NotBefore { get; set; }
        public DateTimeOffset NotAfter { get; set; }
        public string SignatureAlgorithm { get; set; } = "";

        /// <summary>
        /// OID of the signature algorithm, checked alongside the friendly
        /// name so a platform-specific friendly name cannot hide a weak
        /// algorithm. Empty when the OID could not be read.
        /// </summary>
        public string SignatureAlgorithmOid { get; set; } = "";
        public string? KeyAlgorithm { get; set; }

        /// <summary>
        /// OID of the public-key algorithm (rsaEncryption is
        /// 1.2.840.113549.1.1.1), so RSA-ness does not depend on a
        /// platform friendly name. Empty when it could not be read.
        /// </summary>
        public string KeyAlgorithmOid { get; set; } = "";
        public int? KeySize { get; set; }

        /// <summary>
        /// True when the public key could not be read (extraction failed
        /// or no RSA/ECDsa/DSA key material was readable), so the
        /// weak-key check could not be performed for this certificate.
        /// Unknown is never treated as weak — and never as verified.
        /// </summary>
        public bool KeyUnreadable { get; set; }
        public bool IsSelfSigned { get; set; }
        public string StoreLabel { get; set; } = "";
        public StoreName StoreName { get; set; }

        /// <summary>
        /// Store location the certificate was found in, when known.
        /// Remediation commands need it: certutil defaults to the
        /// machine store, so a CurrentUser certificate's delete command
        /// must carry -user or it targets the wrong store.
        /// </summary>
        public StoreLocation? StoreLocation { get; set; }
        public int DaysUntilExpiry { get; set; }
        public bool IsExpired { get; set; }
        public bool IsNotYetValid { get; set; }
    }

    /// <summary>
    /// Outcome of scanning one store: the certificates read, whether the
    /// store was absent (nothing to check) or unreadable (an error to
    /// report), and how many certificates in it could not be parsed.
    /// </summary>
    internal class StoreScanOutcome
    {
        public List<CertificateInfo> Certificates { get; } = new();
        public bool StoreAbsent { get; set; }
        public string? Error { get; set; }
        public int SkippedCertificates { get; set; }
    }

    /// <summary>
    /// What a full scan actually managed to read, so the analysis can
    /// qualify its all-clear findings: a store that was never opened
    /// must not produce a Pass.
    /// </summary>
    internal class CertificateScanDiagnostics
    {
        public int StoresAttempted { get; set; }
        public int StoresRead { get; set; }
        public int StoresAbsent { get; set; }
        public List<(string Label, string Error)> StoreErrors { get; } = new();
        public int SkippedCertificates { get; set; }
    }
}
