$Server = '__SERVER__'
$ErrorActionPreference = 'Stop'
Clear-Host
Write-Host '=== ENCLAVE SCANNER - Verificação anti-cheat ===' -ForegroundColor Green
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$code = (Read-Host 'Código enviado pela staff (aperte Enter se não tiver)').Trim().ToUpper()
$nick = $null
if ($code) {
  try { $rq = Invoke-RestMethod "$Server/api/request/$code" } catch { Write-Host 'Código inválido ou expirado.' -ForegroundColor Red; return }
  $nick = $rq.nick
  Write-Host "Verificação solicitada por: $($rq.by)" -ForegroundColor Cyan
  Write-Host "Verificação de: $nick" -ForegroundColor Cyan
}
Write-Host ''
Write-Host 'O QUE SERÁ VERIFICADO' -ForegroundColor Yellow
Write-Host 'Do jogo (GTA San Andreas / SA-MP):'
Write-Host ' - Módulos (DLLs) carregados no jogo: caminho, tamanho, assinatura digital e hash SHA-256'
Write-Host ' - Textos típicos de cheat na memória do jogo (só o termo encontrado) e regiões de memória executáveis suspeitas'
Write-Host ' - Arquivos .asi .dll .cs .cleo .exe .lua da pasta do jogo: nome, data, hash e conteúdo (o conteúdo fica no seu PC)'
Write-Host ' - Itens apagados da pasta do jogo que estão na Lixeira'
Write-Host 'Do computador (só o relacionado a cheats):'
Write-Host ' - Programas abertos, janelas, drivers, Prefetch, histórico de execução (BAM) e limpeza de logs do Windows'
Write-Host ' - Nomes dos dispositivos USB já conectados'
Write-Host 'NÃO será verificado: histórico de navegador, Discord, mensagens, prints, documentos, fotos e senhas.' -ForegroundColor Green
Write-Host 'Você pode recusar. Nada é coletado antes do aceite.'
if (-not $isAdmin) { Write-Host 'Dica: Prefetch, histórico de execução e logs só funcionam como administrador (botão direito > Executar como administrador).' -ForegroundColor DarkYellow }
if ((Read-Host 'Digite SIM para aceitar') -ne 'SIM') { Write-Host 'Recusado. Nada foi coletado nem enviado.'; return }
if (-not $nick) { $nick = (Read-Host 'Seu nick no servidor').Trim() }
if (-not $nick) { Write-Host 'Nick obrigatório.'; return }
if (-not (Get-Process -Name gta_sa -ErrorAction SilentlyContinue)) { Read-Host 'O GTA está fechado. Abra o GTA/SA-MP agora e aperte Enter (ou aperte Enter sem abrir para pular a parte do jogo aberto)' | Out-Null }

try { $sigs = Invoke-RestMethod "$Server/api/signatures" } catch { Write-Host "Não consegui falar com o servidor: $Server" -ForegroundColor Red; return }
$dir = $null
try { $dir = Split-Path (Get-ItemProperty 'HKCU:\Software\SAMP').gta_sa_exe } catch {}
if (-not $dir -or -not (Test-Path $dir)) { $dir = (Read-Host 'Cole o caminho da pasta do GTA San Andreas').Trim('"') }
if (-not (Test-Path $dir)) { Write-Host 'Pasta não encontrada.' -ForegroundColor Red; return }

Write-Host 'Verificando... (pode levar alguns minutos)' -ForegroundColor Green
$findings = @(); $n = 0
$fileSigs = @($sigs | Where-Object { $_.kind -eq 'file' }); $procSigs = @($sigs | Where-Object { $_.kind -eq 'process' })
$hashSigs = @($sigs | Where-Object { $_.kind -eq 'hash' }); $contSigs = @($sigs | Where-Object { $_.kind -eq 'content' })
$metaSigs = @($sigs | Where-Object { $_.kind -eq 'meta' }); $reqSigs = @($sigs | Where-Object { $_.kind -eq 'required' })
$names = New-Object Collections.Generic.List[string]; $inv = New-Object Collections.Generic.List[object]; $mods = New-Object Collections.Generic.List[object]
$ext = '.asi', '.dll', '.cs', '.cleo', '.exe', '.lua'
function Add-F($t, $s, $i, $d = $null, $m = $null) { $script:findings += @{ type = $t; sig = $s.name; severity = $s.severity; item = $i; added = $d; modified = $m } }

# 1) Pasta do jogo
Get-ChildItem -LiteralPath $dir -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
  $n++; $f = $_; $null = $names.Add($f.Name); $rel = $f.FullName.Substring($dir.Length).TrimStart('\'); $ct = $f.CreationTime.ToString('s'); $mt = $f.LastWriteTime.ToString('s')
  foreach ($s in $fileSigs) { if ($f.Name -match $s.pattern) { Add-F 'arquivo' $s $rel $ct $mt } }
  if ($ext -contains $f.Extension.ToLower() -and $f.Length -le 15MB) {
    $h = ''; try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLower() } catch {}
    $null = $inv.Add(@{ p = $rel; h = $h })
    foreach ($s in $hashSigs) { if ($h -and $h -eq $s.pattern) { Add-F 'hash' $s $rel $ct $mt } }
    if ($contSigs.Count) { try { $txt = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($f.FullName)); foreach ($s in $contSigs) { if ($txt -match $s.pattern) { Add-F 'conteúdo' $s $rel $ct $mt } } } catch {} }
    if ($metaSigs.Count -and $f.Extension -in '.asi', '.dll', '.exe') { try { $v = $f.VersionInfo; $m = "$($v.OriginalFilename) $($v.InternalName) $($v.ProductName) $($v.FileDescription)"; foreach ($s in $metaSigs) { if ($m -match $s.pattern) { Add-F 'metadados' $s $rel $ct $mt } } } catch {} }
  }
}
foreach ($s in $reqSigs) { if (@($names -match $s.pattern).Count -eq 0) { Add-F 'ausente' $s $s.name } }

# 2) Jogo aberto: módulos e memória
$gta = Get-Process -Name gta_sa -ErrorAction SilentlyContinue | Select-Object -First 1
if ($gta) {
  try {
    foreach ($mo in $gta.Modules) {
      $mp = $mo.FileName; if ($mp -like "$env:windir\*") { continue }
      $sg = ''; try { $sg = (Get-AuthenticodeSignature -LiteralPath $mp).Status.ToString() } catch {}
      $mh = ''; try { $mh = (Get-FileHash -LiteralPath $mp -Algorithm SHA256).Hash.ToLower() } catch {}
      $null = $mods.Add(@{ n = $mo.ModuleName; s = $sg; h = $mh.Substring(0, [Math]::Min(16, $mh.Length)); z = [int]($mo.ModuleMemorySize / 1KB) })
      foreach ($s in $fileSigs) { if ($mo.ModuleName -match $s.pattern) { Add-F 'módulo' $s $mo.ModuleName } }
      foreach ($s in $hashSigs) { if ($mh -and $mh -eq $s.pattern) { Add-F 'módulo (hash)' $s $mo.ModuleName } }
    }
  } catch {}
  try {
    Add-Type -TypeDefinition @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices; using System.Text; using System.Text.RegularExpressions;
public static class EsMem {
  [StructLayout(LayoutKind.Sequential)] struct MBI { public IntPtr BaseAddress; public IntPtr AllocationBase; public uint AllocationProtect; public UIntPtr RegionSize; public uint State; public uint Protect; public uint Type; }
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint a, bool i, int pid);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll")] static extern UIntPtr VirtualQueryEx(IntPtr h, IntPtr addr, out MBI m, UIntPtr len);
  [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, UIntPtr n, out UIntPtr read);
  public static string[] Scan(int pid, string[] pats) {
    var o = new List<string>(); IntPtr h = OpenProcess(0x0410, false, pid);
    if (h == IntPtr.Zero) return new[] { "erro:sem acesso à memória do jogo" };
    var rx = new List<Regex>(); foreach (var p in pats) { try { rx.Add(new Regex(p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)); } catch { } }
    long addr = 0, scanned = 0; int rwx = 0; var seen = new HashSet<string>(); var enc = Encoding.GetEncoding(28591);
    while (addr < 0x7FFFFFFF0000L && scanned < 600L * 1024 * 1024) {
      MBI m; if (VirtualQueryEx(h, (IntPtr)addr, out m, (UIntPtr)Marshal.SizeOf(typeof(MBI))) == UIntPtr.Zero) break;
      long size = (long)m.RegionSize.ToUInt64();
      if (m.State == 0x1000 && (m.Protect & 0x101) == 0) {
        if (m.Protect == 0x40 && m.Type == 0x20000) rwx++;
        if (size > 0 && size <= 64L * 1024 * 1024) {
          var buf = new byte[size]; UIntPtr rd;
          if (ReadProcessMemory(h, m.BaseAddress, buf, (UIntPtr)size, out rd) && rd != UIntPtr.Zero) {
            scanned += (long)rd.ToUInt64(); string s = enc.GetString(buf, 0, (int)rd.ToUInt64());
            foreach (var r in rx) { var mt = r.Match(s); if (mt.Success && seen.Add(mt.Value.ToLower())) o.Add("str:" + mt.Value); }
          }
        }
      }
      addr = (long)m.BaseAddress + size; if (size <= 0) break;
    }
    CloseHandle(h); o.Add("rwx:" + rwx); return o.ToArray();
  }
}
'@
    foreach ($l in [EsMem]::Scan($gta.Id, [string[]]@($contSigs | ForEach-Object { $_.pattern }))) {
      if ($l.StartsWith('str:')) { Add-F 'memória' @{ name = 'Texto de cheat na memória do jogo'; severity = 'alto' } $l.Substring(4) }
      elseif ($l.StartsWith('rwx:') -and [int]$l.Substring(4) -gt 0) { Add-F 'memória (rwx)' @{ name = 'Regiões executáveis suspeitas na memória do jogo'; severity = 'aviso' } "$($l.Substring(4)) região(ões)" }
      elseif ($l.StartsWith('erro:')) { Add-F 'memória (acesso)' @{ name = $l.Substring(5); severity = 'aviso' } 'Rode como administrador' }
    }
  } catch {}
}

# 3) Programas, janelas, drivers
Get-Process | ForEach-Object {
  $p = $_; $name = $p.ProcessName; $st = $null; try { $st = $p.StartTime.ToString('s') } catch {}
  foreach ($s in $procSigs) { if ($name -match $s.pattern) { Add-F 'programa' $s $name $st } }
  if ($p.MainWindowTitle) { foreach ($s in $procSigs) { if ($p.MainWindowTitle -match $s.pattern) { Add-F 'janela' $s $name $st } } }
  if ($metaSigs.Count) { try { $v = $p.MainModule.FileVersionInfo; $m = "$($v.OriginalFilename) $($v.InternalName) $($v.ProductName) $($v.FileDescription)"; foreach ($s in $metaSigs) { if ($m -match $s.pattern) { Add-F 'programa (metadados)' $s $name $st } } } catch {} }
}
$oddDrv = @()
try {
  $drv = @(Get-CimInstance Win32_SystemDriver -Filter "State='Running'")
  foreach ($d in $drv) { foreach ($s in $procSigs) { if ($d.Name -match $s.pattern -or $d.DisplayName -match $s.pattern) { Add-F 'driver' $s $d.Name } } }
  $oddDrv = @($drv | Where-Object { $_.PathName -and $_.PathName -notmatch '(?i)\\(system32|syswow64|windows)\\' } | Select-Object -First 20 -ExpandProperty Name)
} catch {}

# 4) Prefetch, histórico de execução (BAM), logs do Windows, USB
$pfCount = -1
try {
  $pf = @(Get-ChildItem 'C:\Windows\Prefetch' -Filter *.pf -ErrorAction Stop); $pfCount = $pf.Count
  foreach ($f in $pf) { foreach ($s in ($fileSigs + $procSigs)) { if ($s.severity -eq 'alto' -and $f.Name -match $s.pattern) { Add-F 'executado (prefetch)' $s $f.Name $f.LastWriteTime.ToString('s') } } }
  if ($pfCount -eq 0) { Add-F 'prefetch vazio' @{ name = 'Pasta Prefetch vazia (pode ter sido limpa)'; severity = 'aviso' } 'Prefetch' }
} catch {}
try {
  foreach ($k in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings' -ErrorAction Stop) {
    $key = Get-Item $k.PSPath
    foreach ($vn in $key.GetValueNames()) {
      if ($vn -like '\Device\*') {
        $leaf = Split-Path $vn -Leaf
        foreach ($s in ($fileSigs + $procSigs)) { if ($s.severity -eq 'alto' -and $leaf -match $s.pattern) { $dt = $null; try { $dt = [DateTime]::FromFileTime([BitConverter]::ToInt64($key.GetValue($vn), 0)).ToString('s') } catch {}; Add-F 'executado (bam)' $s $leaf $dt } }
      }
    }
  }
} catch {}
foreach ($lg in @(@('System', 104), @('Security', 1102))) {
  try { foreach ($e in (Get-WinEvent -FilterHashtable @{ LogName = $lg[0]; Id = $lg[1] } -MaxEvents 3 -ErrorAction Stop)) { Add-F 'log limpo' @{ name = "Registro $($lg[0]) do Windows foi limpo"; severity = 'aviso' } $lg[0] $e.TimeCreated.ToString('s') } } catch {}
}
$usb = @()
try { $usb = @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR' -ErrorAction Stop | ForEach-Object { Get-ChildItem $_.PSPath | ForEach-Object { (Get-ItemProperty $_.PSPath).FriendlyName } } | Where-Object { $_ } | Select-Object -Unique -First 20) } catch {}

# 5) Resultado
$extra = @{ admin = $isAdmin; gameRunning = [bool]$gta; prefetch = $pfCount; modules = @($mods | Select-Object -First 120); usb = $usb; drivers = $oddDrv }
$payload = @{ nick = $nick; code = $code; os = [Environment]::OSVersion.VersionString; filesChecked = $n; findings = $findings; inventory = @($inv | Select-Object -First 400); extra = $extra }
$json = ConvertTo-Json -InputObject $payload -Depth 6
Write-Host ''
Write-Host "Arquivos verificados: $n | Itens suspeitos: $($findings.Count)"
Write-Host 'Isto é TUDO o que será enviado:' -ForegroundColor Yellow
Write-Host $json
if ((Read-Host 'Digite ENVIAR para mandar o resultado à staff') -ne 'ENVIAR') { Write-Host 'Nada foi enviado.'; return }
try { Invoke-RestMethod -Method Post -Uri "$Server/api/scan" -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($json)) | Out-Null; Write-Host 'Resultado enviado. Obrigado!' -ForegroundColor Green }
catch { Write-Host 'Não foi possível enviar (código já usado ou expirado?).' -ForegroundColor Red }
