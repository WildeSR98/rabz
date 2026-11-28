# make-unattend-iso.ps1 - build unattend.iso with autounattend.xml in its root.
#
# The answer file is the template autounattend.xml next to this script. Its
# __TEMP_PASSWORD__ is replaced with a random password: it is needed only until
# the first logon, where the first command resets it to blank.
#
# The image is attached to the VM as a second DVD drive; Windows Setup finds the
# answer file in the root of removable media by itself.
#
# Needs Windows PowerShell 5.1: it has the built-in IMAPI2 library.

$ErrorActionPreference = 'Stop'

$template = Join-Path $PSScriptRoot 'autounattend.xml'
$iso      = 'E:\VMs\ISO\unattend\unattend.iso'

# A random password of unambiguous characters.
$alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
$bytes = New-Object byte[] 20
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$password = -join ($bytes | ForEach-Object { $alphabet[$_ % $alphabet.Length] })

$xml = [System.IO.File]::ReadAllText($template).Replace('__TEMP_PASSWORD__', $password)
[xml]$xml | Out-Null

$stage = Join-Path ([System.IO.Path]::GetTempPath()) ('rabz-unattend-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    [System.IO.File]::WriteAllText((Join-Path $stage 'autounattend.xml'), $xml,
        (New-Object System.Text.UTF8Encoding($false)))

    # IMAPI2 hands the ready image over as an untyped COM stream. It is read
    # through the IStream vtable and written to the file.
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;

public static class RabzVmIso
{
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int ReadDelegate(IntPtr stream, byte[] buffer, int count, IntPtr bytesRead);

    public static long SaveStream(object source, string file)
    {
        Guid iidStream = new Guid("0000000C-0000-0000-C000-000000000046");
        IntPtr unknown = Marshal.GetIUnknownForObject(source);
        IntPtr stream = IntPtr.Zero;
        try
        {
            Marshal.ThrowExceptionForHR(Marshal.QueryInterface(unknown, ref iidStream, out stream));
            IntPtr vtable = Marshal.ReadIntPtr(stream);
            // ISequentialStream::Read is the fourth slot after the three IUnknown methods.
            IntPtr readSlot = Marshal.ReadIntPtr(vtable, 3 * IntPtr.Size);
            ReadDelegate read = (ReadDelegate)Marshal.GetDelegateForFunctionPointer(readSlot, typeof(ReadDelegate));

            long total = 0;
            byte[] buffer = new byte[1 << 20];
            IntPtr count = Marshal.AllocHGlobal(4);
            try
            {
                using (FileStream output = File.Create(file))
                {
                    while (true)
                    {
                        Marshal.WriteInt32(count, 0);
                        Marshal.ThrowExceptionForHR(read(stream, buffer, buffer.Length, count));
                        int chunk = Marshal.ReadInt32(count);
                        if (chunk == 0) break;
                        output.Write(buffer, 0, chunk);
                        total += chunk;
                    }
                }
            }
            finally { Marshal.FreeHGlobal(count); }
            return total;
        }
        finally
        {
            if (stream != IntPtr.Zero) Marshal.Release(stream);
            Marshal.Release(unknown);
        }
    }
}
'@

    $image = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
    # File systems as a number: 1 is ISO9660, 2 is Joliet (long file names).
    $image.FileSystemsToCreate = 3
    $image.VolumeName = 'UNATTEND'
    $image.Root.AddTree($stage, $false) | Out-Null

    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $iso) | Out-Null
    $written = [RabzVmIso]::SaveStream($image.CreateResultImage().ImageStream, $iso)
    "ISO: $iso  $([math]::Round($written / 1KB)) KB"
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}

# Check: the contents of the mounted image.
$mounted = Mount-DiskImage -ImagePath $iso -PassThru
try {
    $letter = ($mounted | Get-Volume).DriveLetter
    Get-ChildItem -LiteralPath "$($letter):\" -Force |
        ForEach-Object { "  in ISO: $($_.Name)  $($_.Length) bytes" }
} finally {
    Dismount-DiskImage -ImagePath $iso | Out-Null
}
