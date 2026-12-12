function Get-ReleaseChecks([string] $Tag) {
    if ($Tag -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+\z') { throw 'Invalid release version.' }
    $rules = Get-Content -LiteralPath "$PSScriptRoot\..\release-checks.json" -Raw | ConvertFrom-Json
    $required = @()
    $optional = @()
    foreach ($rule in $rules) {
        if ([version]$Tag.Substring(1) -lt [version]$rule.since) { break }
        $schema = $rule.schema
        $required += $rule.required
        if ($rule.optional) { $optional += $rule.optional }
    }
    [pscustomobject]@{ Schema = $schema; Required = $required; Optional = $optional }
}

function Assert-ReleaseChecks($Spec, $Proof) {
    if ($Proof.schema_version -ne $Spec.Schema -or $Proof.checks -isnot [array] -or
        $Proof.checks.Count -ne $Spec.Required.Count -or ($Spec.Required | Where-Object { $_ -cnotin $Proof.checks })) {
        throw 'Incomplete release evidence.'
    }
    $seen = @{}
    foreach ($name in 'checks','optional_checks') {
        if ($name -eq 'optional_checks' -and !$Proof.PSObject.Properties[$name]) { continue }
        if ($Proof.$name -isnot [array]) { throw 'Invalid check list.' }
        foreach ($check in $Proof.$name) {
            if ($check -isnot [string] -or $check -cnotmatch '\A[a-z][a-z0-9_]{0,63}\z' -or $seen[$check]) {
                throw 'Invalid or duplicate release check.'
            }
            $seen[$check] = $true
        }
    }
}
