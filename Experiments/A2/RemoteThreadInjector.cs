using System.Runtime.InteropServices;

namespace CapabilityEvaluator.Experiments;

internal static class RemoteThreadInjector
{
    public static int LastError { get; private set; }

    public static bool Inject(int targetPid, string dllPath, CancellationToken ct)
    {
        LastError = 0;
        IntPtr hProc = OpenProcess(0x001F0FFF, false, targetPid);
        if (hProc == IntPtr.Zero) { LastError = Marshal.GetLastWin32Error(); return false; }

        IntPtr pRemote = IntPtr.Zero;
        IntPtr hThread = IntPtr.Zero;

        try
        {
            var dllBytes = System.Text.Encoding.Unicode.GetBytes(dllPath + "\0");
            pRemote = VirtualAllocEx(hProc, IntPtr.Zero, (uint)dllBytes.Length, 0x3000, 0x04);
            if (pRemote == IntPtr.Zero) { LastError = Marshal.GetLastWin32Error(); return false; }

            if (!WriteProcessMemory(hProc, pRemote, dllBytes, (uint)dllBytes.Length, out _))
            { LastError = Marshal.GetLastWin32Error(); return false; }

            IntPtr hKernel32 = GetModuleHandleW("kernel32.dll");

            IntPtr pLoadLibraryW = GetProcAddress(hKernel32, "LoadLibraryW");

            if (pLoadLibraryW == IntPtr.Zero) { LastError = -1; return false; }

            hThread = CreateRemoteThread(hProc, IntPtr.Zero, 0, pLoadLibraryW, pRemote, 0, out _);
            if (hThread == IntPtr.Zero) { LastError = Marshal.GetLastWin32Error(); return false; }

            // DO NOT WAIT HERE. Returning immediately lets the C# thread
            // send the blob to the pipe, which unblocks DllMain.
            return true;
        }
        finally
        {
            if (hThread != IntPtr.Zero) CloseHandle(hThread);
            if (pRemote != IntPtr.Zero) VirtualFreeEx(hProc, pRemote, 0, 0x8000);
            CloseHandle(hProc);
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr hProc, IntPtr addr, uint size, uint alloc, uint prot);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFreeEx(IntPtr hProc, IntPtr addr, uint size, uint free);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr hProc, IntPtr addr, byte[] buf, uint size, out uint written);

    // Added CharSet.Unicode here!
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string name);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern IntPtr GetProcAddress(IntPtr hMod, string proc);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateRemoteThread(IntPtr hProc, IntPtr sa, uint stack, IntPtr start, IntPtr param, uint flags, out uint tid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);
}