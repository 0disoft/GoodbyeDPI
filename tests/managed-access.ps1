# Exercise the manager's ACL check without touching Program Files or registering a service.
$ErrorActionPreference = 'Stop'
$manager = Join-Path $PSScriptRoot '..\packaging\manage.ps1'
$tokens = $null
$errors = $null
$sources = @($manager) + @(Get-ChildItem "$PSScriptRoot\..\packaging\management" -Filter '*.ps1' | ForEach-Object FullName)
$ast = [Management.Automation.Language.Parser]::ParseInput(((Get-Content -LiteralPath $sources -Raw) -join [Environment]::NewLine), [ref] $tokens, [ref] $errors)
if ($errors) { throw ($errors | Out-String) }
$definition = $ast.Find({ param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Assert-ProtectedRoot'
}, $false)
. ([scriptblock]::Create($definition.Extent.Text))

function Get-Acl([string] $LiteralPath) {
    if ($LiteralPath -ne 'C:\Test\GoodbyeDPI') { throw 'Unexpected ACL lookup.' }
    $script:fixture
}

function Check-Access([string] $Sddl, [string] $Rejection = '') {
    $script:fixture = [Security.AccessControl.DirectorySecurity]::new()
    $script:fixture.SetSecurityDescriptorSddlForm($Sddl)
    try { Assert-ProtectedRoot 'C:\Test\GoodbyeDPI' }
    catch {
        if ($Rejection -and $_.Exception.Message.Contains($Rejection)) { return }
        throw
    }
    if ($Rejection) { throw "Unsafe security descriptor was accepted: $Sddl" }
}

$safe = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)'
Check-Access $safe
Check-Access ($safe + '(A;OICIIO;GRGX;;;AU)')
Check-Access ($safe -replace '^O:BA', 'O:BU') 'owned and protected'
Check-Access 'O:BAG:BA' 'owned and protected'
Check-Access ($safe + '(A;OICI;GW;;;BU)') 'unsafe access'
Check-Access ($safe + '(A;OICIIO;FA;;;AU)') 'unsafe access'
Check-Access ($safe + '(A;;DC;;;WD)') 'unsafe access'

# Resolve the invocation's target without executing it or touching the service.
$removeService = $ast.Find({ param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Remove-ManagedService'
}, $false)
$serviceCommand = $removeService.Body.Find({ param($node)
    $node -is [Management.Automation.Language.CommandAst] -and $node.InvocationOperator -eq 'Ampersand'
}, $true)
if (!$serviceCommand -or $serviceCommand.CommandElements[0] -isnot [Management.Automation.Language.ParenExpressionAst]) {
    throw 'Service removal must supply an absolute executable path instead of command lookup.'
}
$serviceTool = & ([scriptblock]::Create($serviceCommand.CommandElements[0].Extent.Text))
if ($serviceTool -ne (Join-Path ([Environment]::SystemDirectory) 'sc.exe') -or
    !(Test-Path -LiteralPath $serviceTool -PathType Leaf)) {
    throw 'Service removal must target the system service controller.'
}
Write-Output 'Managed installation ACL and service command checks passed.'
