using System.Text.Json;

namespace CapabilityEvaluator.Experiments;

/// <summary>
/// Read-only accessor for os_crypt.app_bound_encrypted_key in Chrome's
/// Local State file. Returns the APPB-wrapped key with the 4-byte APPB
/// ASCII prefix stripped. Does not decrypt anything.
/// </summary>
internal static class LocalStateReader
{
    private static readonly byte[] AppbPrefix =
        { (byte)'A', (byte)'P', (byte)'P', (byte)'B' };

    public static byte[]? ReadAppBoundKey(string localStatePath)
    {
        using var stream = File.OpenRead(localStatePath);
        using var doc = JsonDocument.Parse(stream);

        if (!doc.RootElement.TryGetProperty("os_crypt", out var osCrypt))
            return null;

        if (!osCrypt.TryGetProperty("app_bound_encrypted_key", out var keyEl))
            return null;

        var base64 = keyEl.GetString();
        if (string.IsNullOrWhiteSpace(base64))
            return null;

        var raw = Convert.FromBase64String(base64);

        if (raw.Length < AppbPrefix.Length)
            return null;

        for (int i = 0; i < AppbPrefix.Length; i++)
        {
            if (raw[i] != AppbPrefix[i])
                return null;
        }

        return raw[AppbPrefix.Length..];
    }
}