# 범용: 호스트 bash 스크립트 1개를 central user1로 실행하고 결과 파일(/home/user1/<이름>.out.txt)을 회수 (비밀번호는 Claude가 보지 않음)
# 실행: powershell -NoProfile -ExecutionPolicy Bypass -File <이 파일> -Sh <호스트 .sh 절대경로>
# 스크립트 규칙: 자기 출력을 /home/user1/<스크립트 이름>.out.txt 에 noclobber로 씀
param([Parameter(Mandatory)][string]$Sh)
$ErrorActionPreference = 'Stop'
try { Set-PSReadLineOption -HistorySaveStyle SaveNothing } catch {}
$vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
$vmx   = 'E:\SecureOps\VM-gns3\central-mgmt-g\central-mgmt-g.vmx'
$n     = [IO.Path]::GetFileNameWithoutExtension($Sh)
$gsh   = "/home/user1/$n.sh"
$gout  = "/home/user1/$n.out.txt"
$dst   = Join-Path (Split-Path $Sh) "$n.out.txt"
if (-not ((& $vmrun -T ws list) -contains $vmx)) { 'STOP central not running'; return }
if (Test-Path $dst) { 'STOP host result exists'; return }
"{0}  {1}.sh" -f (Get-FileHash $Sh).Hash.ToLower(), $n
$sec = Read-Host 'central-mgmt-g user1 password' -AsSecureString
$ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
try {
    $p = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
    & $vmrun -T ws -gu user1 -gp $p fileExistsInGuest $vmx $gout | Out-Null
    if ($LASTEXITCODE -eq 0) { 'STOP guest result exists'; return }
    & $vmrun -T ws -gu user1 -gp $p copyFileFromHostToGuest $vmx $Sh $gsh; "copy exit=$LASTEXITCODE"
    & $vmrun -T ws -gu user1 -gp $p runProgramInGuest $vmx /bin/bash $gsh; "run exit=$LASTEXITCODE"
    & $vmrun -T ws -gu user1 -gp $p copyFileFromGuestToHost $vmx $gout $dst; "fetch exit=$LASTEXITCODE"
} finally { $p = $null; [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr); $sec.Dispose() }
"{0}  {1}.out.txt" -f (Get-FileHash $dst).Hash.ToLower(), $n
Get-Content $dst -Encoding UTF8
''
