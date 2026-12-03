using System.Globalization;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Bower.Source.File;

internal static partial class DockerFileId
{
    internal static string Read(SafeFileHandle handle)
    {
        if (OperatingSystem.IsLinux()) return LinuxTailFile.HandleId(handle);
        if (OperatingSystem.IsMacOS())
        {
            int result = RuntimeInformation.ProcessArchitecture == Architecture.X64
                ? FStatInode64(handle, out DarwinStat stat)
                : FStat(handle, out stat);
            if (result == 0) return string.Create(CultureInfo.InvariantCulture, $"{stat.Device}:{stat.Inode}");
        }
        if (OperatingSystem.IsWindows() && FileInformation(handle, out WindowsFileInformation info) != 0)
            return string.Create(CultureInfo.InvariantCulture, $"{info.Volume}:{((ulong)info.IndexHigh << 32) | info.IndexLow}");
        throw new IOException(FileTailFailures.ReadFailed);
    }

    // Darwin 64-bit struct stat (dev_t and ino64_t).
    [StructLayout(LayoutKind.Explicit, Size = 144)]
    private struct DarwinStat
    {
        [FieldOffset(0)] public uint Device;
        [FieldOffset(8)] public ulong Inode;
    }

    [LibraryImport("libSystem.B.dylib", EntryPoint = "fstat")]
    private static partial int FStat(SafeFileHandle handle, out DarwinStat stat);

    [LibraryImport("libSystem.B.dylib", EntryPoint = "fstat$INODE64")]
    private static partial int FStatInode64(SafeFileHandle handle, out DarwinStat stat);

    [StructLayout(LayoutKind.Explicit, Size = 52)]
    private struct WindowsFileInformation
    {
        [FieldOffset(28)] public uint Volume;
        [FieldOffset(44)] public uint IndexHigh;
        [FieldOffset(48)] public uint IndexLow;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "GetFileInformationByHandle")]
    private static partial int FileInformation(SafeFileHandle handle, out WindowsFileInformation info);
}
