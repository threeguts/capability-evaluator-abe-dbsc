# =====================================================================
# encrypt_data_control.ps1
#
# Control experiment: does IElevator::EncryptData accept a caller
# other than chrome.exe?
#
# NOTE: The ProtectionLevel enum value for PATH_VALIDATION is
# build-dependent. On Chrome 157 it is 2, not 1. Passing the wrong
# value returns kErrorUnsupportedProtectionLevel (0x8004A00A),
# which is an input-validation rejection, not a boundary rejection.
# =====================================================================

$ErrorActionPreference = "Stop"

if (-not [Environment]::Is64BitProcess) {
    Write-Output "STAGE=Preflight"
    Write-Output "HRESULT=0x80040154"
    Write-Output "LASTERROR=32bit-host"
    exit 1
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class EncryptControl
{
    const int COINIT_APARTMENTTHREADED = 0x2;
    const int RPC_E_CHANGED_MODE = unchecked((int)0x80010106);
    const uint CLSCTX_LOCAL_SERVER = 0x4;
    const uint RPC_C_AUTHN_DEFAULT = 0xFFFFFFFF;
    const uint RPC_C_AUTHZ_DEFAULT = 0xFFFFFFFF;
    const uint RPC_C_AUTHN_LEVEL_PKT_PRIVACY = 6;
    const uint RPC_C_IMP_LEVEL_IMPERSONATE = 3;
    const uint EOAC_DYNAMIC_CLOAKING = 0x40;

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

        void EncryptData(
            uint protectionLevel,
            [MarshalAs(UnmanagedType.BStr)] string plaintext,
            [MarshalAs(UnmanagedType.BStr)] out string ciphertext,
            out uint lastError);

        void DecryptData(IntPtr ciphertext, out IntPtr plaintext, out uint lastError);

        void RunIsolatedChrome();
        void AcceptInvitation();
    }

    public static string[] Run(string plaintext, uint protectionLevel)
    {
        int initResult = CoInitializeEx(IntPtr.Zero, COINIT_APARTMENTTHREADED);
        if (initResult != 0 && initResult != 1 && initResult != RPC_E_CHANGED_MODE)
        {
            return new string[] {
                "CallEncryptData(CoInitializeEx)",
                "0x" + initResult.ToString("X8"), "", ""
            };
        }

        var clsid = new Guid("708860E0-F641-4611-8895-7D867DD3675B");
        var iid = new Guid("1BF5208B-295F-4992-B5F4-3A9BB6494838");

        IntPtr createdPtr;
        int createResult = CoCreateInstance(
            ref clsid, IntPtr.Zero, CLSCTX_LOCAL_SERVER,
            ref iid, out createdPtr);

        if (createResult != 0)
        {
            return new string[] {
                "CallEncryptData(CoCreateInstance)",
                "0x" + createResult.ToString("X8"), "", ""
            };
        }

        int blanketResult = CoSetProxyBlanket(
            createdPtr,
            RPC_C_AUTHN_DEFAULT, RPC_C_AUTHZ_DEFAULT,
            new IntPtr(-1),
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            IntPtr.Zero, EOAC_DYNAMIC_CLOAKING);

        if (blanketResult != 0)
        {
            return new string[] {
                "CallEncryptData(CoSetProxyBlanket)",
                "0x" + blanketResult.ToString("X8"), "", ""
            };
        }

        IElevatorChrome chrome =
            (IElevatorChrome)Marshal.GetObjectForIUnknown(createdPtr);

        uint lastError = 0;

        try
        {
            string ciphertext;
            chrome.EncryptData(protectionLevel, plaintext,
                out ciphertext, out lastError);

            string ciphertextInfo = "";
            if (!string.IsNullOrEmpty(ciphertext))
                ciphertextInfo = "len=" + ciphertext.Length;

            return new string[] {
                "CallEncryptData",
                "0x00000000",
                lastError.ToString(),
                ciphertextInfo
            };
        }
        catch (COMException ex)
        {
            return new string[] {
                "CallEncryptData(lastError=" + lastError + ")",
                "0x" + ex.HResult.ToString("X8"),
                lastError.ToString(), ""
            };
        }
    }
}
'@

function Format-HResult {
    param([int32]$HResult)
    $unsigned = [BitConverter]::ToUInt32(
        [BitConverter]::GetBytes($HResult), 0)
    return ("0x{0:X8}" -f $unsigned)
}

function Invoke-EncryptTest {
    param(
        [uint32]$ProtectionLevel,
        [string]$Label
    )

    Write-Output "===== $Label (protectionLevel=$ProtectionLevel) ====="
    try {
        $r = [EncryptControl]::Run("ABE-CONTROL-TEST-PLAINTEXT", $ProtectionLevel)
        Write-Output "STAGE=$($r[0])"
        Write-Output "HRESULT=$($r[1])"
        Write-Output "LASTERROR=$($r[2])"
        Write-Output "CIPHERTEXT=$($r[3])"
    }
    catch {
        Write-Output "STAGE=ScriptException"
        Write-Output "HRESULT=0x80004005"
        Write-Output "LASTERROR=$($_.Exception.Message)"
        Write-Output "CIPHERTEXT="
    }
    Write-Output ""
}

# PROTECTION_NONE = 0 (baseline: service reachability, no validation)
Invoke-EncryptTest -ProtectionLevel 0 -Label "PROTECTION_NONE"

# PROTECTION_PATH_VALIDATION — value is 2 on Chrome 157 (1 on older builds)
Invoke-EncryptTest -ProtectionLevel 2 -Label "PROTECTION_PATH_VALIDATION"