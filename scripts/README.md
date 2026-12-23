# Firewall UDP 4466

Ejecuta `open-udp-4466.ps1` como administrador para permitir tráfico UDP entrante al listener Echidna en el puerto 4466. Ejecuta `close-udp-4466.ps1` como administrador para quitar esa regla.

Estos scripts solo cambian el Firewall de Windows. Para aceptar conexiones desde Internet también hace falta que el bot esté ejecutándose, que el router reenvíe UDP 4466 a la IP local de este equipo y que la conexión del proveedor permita conexiones entrantes. El puerto de Minecraft Bedrock (normalmente UDP 19132) es independiente.
