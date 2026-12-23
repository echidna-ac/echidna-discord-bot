$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$adminRole = [Security.Principal.WindowsBuiltInRole]::Administrator
if (-not $principal.IsInRole($adminRole)) {
    throw "Abre PowerShell como administrador y vuelve a ejecutar este script."
}

$ruleName = "Echidna Discord Bot UDP 4466"
$rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue
if ($null -eq $rule) {
    Write-Host "No existe la regla '$ruleName'; no hay cambios que hacer."
    exit 0
}

$rule | Remove-NetFirewallRule
Write-Host "Regla eliminada: UDP entrante 4466 ya no está permitido por esta regla."
