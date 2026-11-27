param(
    [Parameter(Mandatory = $true)]
    [string] $Hwnd,
    [ValidateRange(0, 10)]
    [int] $PreviewCount = 0
)

# Read selected names through Windows accessibility, without remote allocation,
# input simulation, or invoking a control's default action.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class RadminSelectionNative
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetClassName(IntPtr hwnd, StringBuilder name, int count);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr SendMessageTimeout(IntPtr hwnd, uint message,
        IntPtr wp, IntPtr lp, uint flags, uint timeout, out UIntPtr result);

    [DllImport("oleacc.dll")]
    public static extern int AccessibleObjectFromWindow(IntPtr hwnd, uint objectId,
        ref Guid interfaceId, [MarshalAs(UnmanagedType.Interface)] out object result);
}
'@

$value = if ($Hwnd.StartsWith('0x')) {
    [Convert]::ToInt64($Hwnd.Substring(2), 16)
} else {
    [long]::Parse($Hwnd)
}
$handle = [IntPtr]::new($value)
$className = [Text.StringBuilder]::new(256)
[void][RadminSelectionNative]::GetClassName($handle, $className, $className.Capacity)
if ($className.ToString() -ne 'SysListView32') {
    throw 'The handle must identify a current SysListView32 control.'
}
[uint32]$ownerId = 0
[void][RadminSelectionNative]::GetWindowThreadProcessId($handle, [ref]$ownerId)
$process = [Diagnostics.Process]::GetProcessById($ownerId)
try {
    $image = $process.MainModule.FileName
} finally {
    $process.Dispose()
}
if ([IO.Path]::GetFileName($image) -ine 'Radmin.exe') {
    throw 'The control does not belong to Radmin.exe.'
}

$selection = [Collections.Generic.List[int]]::new()
$previous = -1
while ($selection.Count -lt 1024) {
    [UIntPtr]$result = [UIntPtr]::Zero
    $ok = [RadminSelectionNative]::SendMessageTimeout($handle, 0x100C,
        [IntPtr]::new($previous), [IntPtr]::new(2), 3, 300, [ref]$result)
    if ($ok -eq [IntPtr]::Zero) {
        throw 'LVM_GETNEXTITEM timed out or was denied.'
    }
    $index = [long]($result.ToUInt64() -band 0xFFFFFFFFL)
    if ($index -eq 0xFFFFFFFFL) { break }
    if ($index -le $previous) { throw 'Selection changed while reading.' }
    $selection.Add([int]$index)
    $previous = [int]$index
}

$iid = [Guid]'618736E0-3C3D-11CF-810C-00AA00389B71'
$accessibleObject = $null
$hr = [RadminSelectionNative]::AccessibleObjectFromWindow($handle, 0xFFFFFFFCL,
    [ref]$iid, [ref]$accessibleObject)
if ($hr -lt 0) {
    [Runtime.InteropServices.Marshal]::ThrowExceptionForHR($hr)
}
try {
    $accessible = $accessibleObject
    [UIntPtr]$countResult = [UIntPtr]::Zero
    $ok = [RadminSelectionNative]::SendMessageTimeout($handle, 0x1004,
        [IntPtr]::Zero, [IntPtr]::Zero, 3, 300, [ref]$countResult)
    if ($ok -eq [IntPtr]::Zero) { throw 'LVM_GETITEMCOUNT timed out or was denied.' }
    $itemCount = [int]$countResult.ToUInt64()

    function Read-AccessibleItem([int] $Index) {
        try {
            $childId = [int]($Index + 1)
            [PSCustomObject]@{
                Index = $Index
                ChildId = $childId
                Name = $accessible.accName($childId)
                Role = $accessible.accRole($childId)
                SelectedAtRead = (([int]$accessible.accState($childId) -band 2) -ne 0)
                Error = $null
            }
        } catch {
            [PSCustomObject]@{ Index = $Index; Name = $null; Error = $_.Exception.Message }
        }
    }
    $items = foreach ($index in $selection) { Read-AccessibleItem $index }
    $preview = for ($index = 0; $index -lt [Math]::Min($PreviewCount, $itemCount); $index++) {
        Read-AccessibleItem $index
    }
    [PSCustomObject]@{
        Mode = 'read-only'
        SnapshotAtomic = $false
        Hwnd = $Hwnd
        ProcessId = $ownerId
        AccessibleChildCount = $accessible.accChildCount
        ListItemCount = $itemCount
        SelectedItems = @($items)
        PreviewItems = @($preview)
        Truncated = ($selection.Count -ge 1024)
    } | ConvertTo-Json -Depth 5
} finally {
    if ($null -ne $accessibleObject -and [Runtime.InteropServices.Marshal]::IsComObject($accessibleObject)) {
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($accessibleObject)
    }
}
