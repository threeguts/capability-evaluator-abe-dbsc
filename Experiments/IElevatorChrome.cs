using System.Runtime.InteropServices;

namespace CapabilityEvaluator.Experiments;

[ComImport]
[Guid("1BF5208B-295F-4992-B5F4-3A9BB6494838")]
[InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
internal interface IElevatorChrome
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

    void DecryptData(
        IntPtr ciphertext,
        out IntPtr plaintext,
        out uint lastError);

    void RunIsolatedChrome();
    void AcceptInvitation();
}