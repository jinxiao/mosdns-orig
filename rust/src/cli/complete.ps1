# Pass literal argument values to the completion protocol. Incomplete
# PowerShell syntax is never run as a command.
Register-ArgumentCompleter -Native -CommandName 'mosdns-rust' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $parts = @()
    foreach ($node in $commandAst.CommandElements | Select-Object -Skip 1) {
        if ($node.Extent.EndOffset -ge $cursorPosition) {
            # CompleteInput can include the rest of the current word.
            if ($node.Extent.StartOffset -lt $cursorPosition -and $node.Extent.EndOffset -gt $cursorPosition) {
                $wordToComplete = $node.Extent.Text.Substring(0, $cursorPosition - $node.Extent.StartOffset)
            }
            break
        }
        if ($node -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
            $parts += $node.Value
        } else {
            $parts += $node.Extent.Text
        }
    }
    $flag = ''
    if ($wordToComplete -match '^(--[a-zA-Z-]*=)') { $flag = $Matches[1] }
    if (!$wordToComplete -and ($PSVersionTable.PSVersion -lt [version]'7.3' -or
                               $PSNativeCommandArgumentPassing -eq 'Legacy')) {
        $wordToComplete = '""'
    }
    $parts += $wordToComplete
    $lines = @(& mosdns-rust @REQUEST@ @parts 2>$null)
    if ($lines.Count -lt 2) {
        if ($lines.Count -eq 1 -and $lines[0] -eq ':4') { '' }
        return
    }
    $items = @($lines[0..($lines.Count-2)] | ForEach-Object {
        $name, $description = $_ -split "`t", 2
        [pscustomobject]@{ Name = $flag + $name; Help = $description }
    } | Sort-Object Name)
    $mode = ''
    if (Get-Command Get-PSReadLineKeyHandler -ErrorAction SilentlyContinue) {
        $mode = Get-PSReadLineKeyHandler | Where-Object Key -eq 'Tab' | ForEach-Object Function | Select-Object -First 1
    }
    $width = ($items.Name | ForEach-Object Length | Measure-Object -Maximum).Maximum
    foreach ($item in $items) {
        $text = $item.Name
        $tip = if ($item.Help) { $item.Help } else { ' ' }
        if ($mode -eq 'Complete' -and $items.Count -gt 1) {
            $text = $text.PadRight($width)
            if ($item.Help) { $text += "  ($tip)" }
        } elseif ($mode -in 'MenuComplete','Complete') {
            $text += ' '
        }
        [System.Management.Automation.CompletionResult]::new($text, $text.TrimEnd(), 'ParameterValue', $tip)
    }
}
