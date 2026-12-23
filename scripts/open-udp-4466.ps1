$ErrorActionPreference = "Stop"

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$adminRole = [Security.Principal.WindowsBuiltInRole]::Administrator
if (-not $principal.IsInRole($adminRole)) {
    throw "Abre PowerShell como administrador y vuelve a ejecutar este script."
}

$ruleName = "Echidna Discord Bot UDP 4466"
Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue

New-NetFirewallRule `
    -DisplayName $ruleName `
    -Direction Inbound `
    -Action Allow `
    -Protocol UDP `
    -LocalPort 4466 `
    -RemoteAddress Any `
    -Profile Any `
    -Enabled True | Out-Null

Write-Host "Regla activa: UDP entrante 4466 permitido en todos los perfiles de red."
Write-Host "El bot debe estar ejecutándose y escuchando en UDP 4466."
Write-Host "Para conexiones desde Internet, configura también el reenvío UDP 4466 en el router hacia este equipo."
