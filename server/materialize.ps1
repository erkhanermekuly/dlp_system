# Makes the server's sources ordinary files again before a build.
#
# OneDrive turns synced files into cloud files (reparse points, tag 0x9000xx1A). Since Go 1.23 such files count as
# irregular, and Go 1.27 then cannot resolve the imports of a package whose sources are cloud files ("cannot find
# package"). Rewriting a file with its own content makes it an ordinary file until OneDrive syncs it again. The lasting
# remedy is to keep the project outside OneDrive.
param([string]$Root = $PSScriptRoot)
$cloud = [IO.FileAttributes]::ReparsePoint
$count = 0
Get-ChildItem -Path $Root -Recurse -File -Include *.go, go.mod, go.sum, *.sql -ErrorAction SilentlyContinue |
    Where-Object { $_.Attributes -band $cloud } |
    ForEach-Object {
        $bytes = [IO.File]::ReadAllBytes($_.FullName)
        $readOnly = $_.IsReadOnly
        Remove-Item -LiteralPath $_.FullName -Force
        [IO.File]::WriteAllBytes($_.FullName, $bytes)
        if ($readOnly) { Set-ItemProperty -LiteralPath $_.FullName -Name IsReadOnly -Value $true }
        $count++
    }
if ($count -gt 0) { Write-Host "materialize: $count cloud files of OneDrive made ordinary files for Go" }
