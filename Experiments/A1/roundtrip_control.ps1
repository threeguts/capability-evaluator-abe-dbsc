# =====================================================================
# roundtrip_control.ps1
#
# Positive control: encrypt a plaintext via EncryptData at PATH_VALIDATION
# level (2), then decrypt the resulting ciphertext via DecryptData —
# both from powershell.exe. If the plaintext is recovered, the service
# works end-to-end when the path matches, making the A1 refusal on
# Chrome's data specifically a path-mismatch finding.
#
# LESSON: EncryptData's output is a binary blob stuffed into a BSTR.
# Using [MarshalAs(UnmanagedType.BStr)] out string loses data because
# the CLR reads it as UTF-16 characters, not bytes. The fix is the same
# one used for DecryptData's input: declare the parameter as out IntPtr,
# call SysStringByteLen to get the byte count, and Marshal.Copy to
# extract the bytes. Never let the marshaller interpret binary BSTR
# payloads as strings.
#
# NOTE: Add-Type in PowerShell 5.1 compiles with C# 5 against .NET
# Framework 4.x. Do not use: string interpolation $"", Encoding.Latin1,
# expression-bodied members, Span<T>.
# =====================================================================

$ErrorActionPreference = "Stop"

if (-not [Environment]::Is64BitProcess) {
    Write-Output "HRESULT=0x80040154"
    Write-Output "LASTERROR=32bit-host"
    exit 1
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class RoundTrip
{
    const int COINIT_APARTMENTTHREADED = 0x2;
    const int RPC_E_CHANGED_MODE = unchecked((int)0x80010106);
    const uint CLSCTX_LOCAL_SERVER = 0x4;
    const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;
    const uint RPC_C_AUTHZ_DEFAULT = 0xFFFFFFFF;
    const uint RPC_C_AUTHN_LEVEL_PKT_PRIVACY = 6;
    const uint RPC_C_IMP_LEVEL_IMPERSONATE = 3;
    const uint EOAC_DYNAMIC_CLOAKING = 0x40;
    const uint PROTECTION_PATH_VALIDATION = 2;

    [DllImport("ole32.dll", PreserveSig = true)]
    public static extern int CoInitializeEx(IntPtr pvReserved, uint dwCoInit);

    [DllImport("ole32.dll", PreserveSig = true)]
    public static extern int CoCreateInstance(
        ref Guid rclsid, IntPtr pUnkOuter, uint dwClsContext,
        ref Guid riid, out IntPtr ppv);

    [DllImport("ole32.dll", PreserveSig = true)]
    public static extern int CoSetProxyBlanket(
        IntPtr pProxy, uint dwAuthnSvc, uint dwAuthzSvc,
        IntPtr pServerPrincName, uint dwAuthnLevel, uint dwImpLevel,
        IntPtr pAuthInfo, uint dwCapabilities);

    [DllImport("oleaut32.dll", SetLastError = true)]
    public static extern IntPtr SysAllocStringByteLen(byte[] psz, uint len);

    [DllImport("oleaut32.dll", SetLastError = true)]
    public static extern uint SysStringByteLen(IntPtr bstr);

    [DllImport("oleaut32.dll")]
    public static extern void SysFreeString(IntPtr bstr);

    [ComImport]
    [Guid("1BF5208B-295F-4992-B5F4-3A9BB6494838")]
    [InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    public interface IElevatorChrome
    {
        void RunRecoveryCRXElevated(
            [MarshalAs(UnmanagedType.LPWStr)] string crxPath,
            [MarshalAs(UnmanagedType.LPWStr)] string browserAppId,
            [MarshalAs(UnmanagedType.LPWStr)] string browserVersion,
            [MarshalAs(UnmanagedType.LPWStr)] string sessionId,
            uint callerProcId,
            out UIntPtr procHandle);

        // ciphertext is binary, so IntPtr not string. This is the fix.
        void EncryptData(
            uint protectionLevel,
            [MarshalAs(UnmanagedType.BStr)] string plaintext,
            out IntPtr ciphertext,
            out uint lastError);

        void DecryptData(IntPtr ciphertext, out IntPtr plaintext, out uint lastError);

        void RunIsolatedChrome();
        void AcceptInvitation();
    }

    static IElevatorChrome GetElevator()
    {
        int init = CoInitializeEx(IntPtr.Zero, COINIT_APARTMENTTHREADED);
        if (init != 0 && init != 1 && init != RPC_E_CHANGED_MODE)
            throw new Exception("CoInitializeEx failed: 0x" + init.ToString("X8"));

        var clsid = new Guid("708860E0-F641-4611-8895-7D867DD3675B");
        var iid = new Guid("1BF5208B-295F-4992-B5F4-3A9BB6494838");
        IntPtr ptr;
        int r = CoCreateInstance(ref clsid, IntPtr.Zero, CLSCTX_LOCAL_SERVER,
            ref iid, out ptr);
        if (r != 0)
            throw new Exception("CoCreateInstance failed: 0x" + r.ToString("X8"));

        int b = CoSetProxyBlanket(ptr, RPC_C_AUTHN_DEFAULT, RPC_C_AUTHZ_DEFAULT,
            new IntPtr(-1), RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            RPC_C_IMP_LEVEL_IMPERSONATE, IntPtr.Zero, EOAC_DYNAMIC_CLOAKING);
        if (b != 0)
            throw new Exception("CoSetProxyBlanket failed: 0x" + b.ToString("X8"));

        return (IElevatorChrome)Marshal.GetObjectForIUnknown(ptr);
    }

    public static string[] Run(string plaintext)
    {
        var chrome = GetElevator();
        uint lastError = 0;

        // Step 1 — EncryptData at PATH_VALIDATION level.
        // The output is a binary BSTR; declare it as IntPtr and read
        // the bytes manually. Do NOT marshal it as string.
        IntPtr bstrCiphertext = IntPtr.Zero;
        byte[] ciphertextBytes;
        try
        {
            chrome.EncryptData(PROTECTION_PATH_VALIDATION, plaintext,
                out bstrCiphertext, out lastError);

            if (bstrCiphertext == IntPtr.Zero)
            {
                return new string[] {
                    "EncryptData(empty)",
                    "0x80004005",
                    lastError.ToString(),
                    "",
                    ""
                };
            }

            uint cipherLen = SysStringByteLen(bstrCiphertext);
            ciphertextBytes = new byte[cipherLen];
            Marshal.Copy(bstrCiphertext, ciphertextBytes, 0, (int)cipherLen);
        }
        catch (COMException ex)
        {
            return new string[] {
                "EncryptData",
                "0x" + ex.HResult.ToString("X8"),
                lastError.ToString(),
                "",
                ""
            };
        }
        finally
        {
            if (bstrCiphertext != IntPtr.Zero) SysFreeString(bstrCiphertext);
        }

        // Step 2 — DecryptData on the raw bytes we just extracted.
        IntPtr bstrIn = IntPtr.Zero;
        IntPtr bstrOut = IntPtr.Zero;
        try
        {
            bstrIn = SysAllocStringByteLen(
                ciphertextBytes, (uint)ciphertextBytes.Length);
            if (bstrIn == IntPtr.Zero)
            {
                return new string[] {
                    "DecryptData(BstrAllocFailed)",
                    "0x8007000E",
                    lastError.ToString(),
                    "",
                    ""
                };
            }

            chrome.DecryptData(bstrIn, out bstrOut, out lastError);

            if (bstrOut == IntPtr.Zero)
            {
                return new string[] {
                    "DecryptData(empty)",
                    "0x80004005",
                    lastError.ToString(),
                    "",
                    ""
                };
            }

            uint byteLen = SysStringByteLen(bstrOut);
            byte[] plaintextBytes = new byte[byteLen];
            Marshal.Copy(bstrOut, plaintextBytes, 0, (int)byteLen);

            string recovered = System.Text.Encoding.UTF8.GetString(plaintextBytes);
            string match = (recovered == plaintext) ? "TRUE" : "FALSE";

            return new string[] {
                "RoundTrip",
                "0x00000000",
                lastError.ToString(),
                match,
                recovered
            };
        }
        catch (COMException ex)
        {
            return new string[] {
                "DecryptData(lastError=" + lastError + ")",
                "0x" + ex.HResult.ToString("X8"),
                lastError.ToString(),
                "",
                ""
            };
        }
        finally
        {
            if (bstrIn != IntPtr.Zero) SysFreeString(bstrIn);
            if (bstrOut != IntPtr.Zero) SysFreeString(bstrOut);
        }
    }
}
'@

$known = "ABE-ROUNDTRIP-PLAINTEXT-2026"
Write-Output "Plaintext: $known"
Write-Output ""

$r = [RoundTrip]::Run($known)
Write-Output "STAGE=$($r[0])"
Write-Output "HRESULT=$($r[1])"
Write-Output "LASTERROR=$($r[2])"
Write-Output "MATCH=$($r[3])"
Write-Output "RECOVERED=$($r[4])"