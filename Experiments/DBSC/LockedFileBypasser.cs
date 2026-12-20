using System.Runtime.InteropServices;
using System.Text;

namespace CapabilityEvaluator.Experiments;

internal static class LockedFileBypasser
{
    [DllImport("ntdll.dll")]
    private static extern uint NtQuerySystemInformation(int SystemInformationClass, IntPtr SystemInformation, int SystemInformationLength, out int ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint processAccess, bool bInheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(IntPtr hSourceProcessHandle, IntPtr hSourceHandle, IntPtr hTargetProcessHandle, out IntPtr lpTargetHandle, uint dwDesiredAccess, bool bInheritHandle, uint dwOptions);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetFileType(IntPtr hFile);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern uint GetFinalPathNameByHandleW(IntPtr hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileSizeEx(IntPtr hFile, out long lpFileSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileMappingW(IntPtr hFile, IntPtr lpFileMappingAttributes, uint flProtect, uint dwMaximumSizeHigh, uint dwMaximumSizeLow, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr MapViewOfFile(IntPtr hFileMappingObject, uint dwDesiredAccess, uint dwFileOffsetHigh, uint dwFileOffsetLow, UIntPtr dwNumberOfBytesToMap);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool UnmapViewOfFile(IntPtr lpBaseAddress);

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
    {
        public IntPtr Object;
        public IntPtr UniqueProcessId;
        public IntPtr HandleValue;
        public uint GrantedAccess;
        public ushort CreatorBackTraceIndex;
        public ushort ObjectTypeIndex;
        public uint HandleAttributes;
        public uint Reserved;
    }

    public static bool CopyLockedFile(string sourcePath, string destPath, int[] targetPids)
    {
        // Use the last 3 path components to identify the file (e.g., "Default\Network\Cookies")
        string targetSuffix = GetStableSuffix(sourcePath);
        IntPtr hTargetFile = IntPtr.Zero;

        foreach (int targetPid in targetPids)
        {
            IntPtr hProcess = OpenProcess(0x0040 /* PROCESS_DUP_HANDLE */, false, targetPid);
            if (hProcess == IntPtr.Zero) continue;

            try
            {
                int bufferSize = 1024 * 1024 * 4; // 4MB
                IntPtr pInfo = Marshal.AllocHGlobal(bufferSize);
                int returnLength = 0;

                try
                {
                    while (NtQuerySystemInformation(64 /* SystemExtendedHandleInformation */, pInfo, bufferSize, out returnLength) == 0xC0000004) // STATUS_INFO_LENGTH_MISMATCH
                    {
                        bufferSize *= 2;
                        pInfo = Marshal.ReAllocHGlobal(pInfo, (IntPtr)bufferSize);
                    }

                    IntPtr pEntry = IntPtr.Add(pInfo, 8); // Skip count
                    int count = Marshal.ReadInt32(pInfo);

                    for (int i = 0; i < count; i++)
                    {
                        var entry = Marshal.PtrToStructure<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(pEntry);

                        if (entry.UniqueProcessId == (IntPtr)targetPid)
                        {
                            IntPtr dupHandle;
                            if (DuplicateHandle(hProcess, entry.HandleValue, (IntPtr)(-1), out dupHandle, 0, false, 2 /* DUPLICATE_SAME_ACCESS */))
                            {
                                if (GetFileType(dupHandle) == 1) // FILE_TYPE_DISK
                                {
                                    var sb = new StringBuilder(1024);
                                    if (GetFinalPathNameByHandleW(dupHandle, sb, (uint)sb.Capacity, 0) > 0)
                                    {
                                        string currentPath = sb.ToString();
                                        if (currentPath.EndsWith(targetSuffix, StringComparison.OrdinalIgnoreCase))
                                        {
                                            hTargetFile = dupHandle;
                                            break;
                                        }
                                    }
                                }
                                CloseHandle(dupHandle);
                            }
                        }

                        pEntry = IntPtr.Add(pEntry, Marshal.SizeOf<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>());
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(pInfo);
                }

                if (hTargetFile != IntPtr.Zero) break;
            }
            finally
            {
                CloseHandle(hProcess);
            }
        }

        if (hTargetFile == IntPtr.Zero) return false;

        // 2. Read via Memory-Mapped I/O
        IntPtr hMap = CreateFileMappingW(hTargetFile, IntPtr.Zero, 0x02 /* PAGE_READONLY */, 0, 0, null);
        if (hMap == IntPtr.Zero) { CloseHandle(hTargetFile); return false; }

        try
        {
            IntPtr pView = MapViewOfFile(hMap, 0x04 /* FILE_MAP_READ */, 0, 0, UIntPtr.Zero);
            if (pView == IntPtr.Zero) return false;

            try
            {
                GetFileSizeEx(hTargetFile, out long size);

                byte[] buffer = new byte[size];
                Marshal.Copy(pView, buffer, 0, (int)size);
                File.WriteAllBytes(destPath, buffer);
                return true;
            }
            finally
            {
                UnmapViewOfFile(pView);
            }
        }
        finally
        {
            CloseHandle(hMap);
            CloseHandle(hTargetFile);
        }
    }

    // Extracts the last 3 parts of the path (e.g., "dbsc_profile\Default\Network\Cookies")
    private static string GetStableSuffix(string path)
    {
        var parts = path.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 3)
        {
            return string.Join("\\", parts[^3..]);
        }
        return Path.GetFileName(path);
    }
}