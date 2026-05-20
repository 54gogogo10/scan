#Requires -Version 5.1
<#
.SYNOPSIS
  Port Scanner GUI — Interactive visual port scanner with EN/CN language support.
.DESCRIPTION
  Dark-themed Windows Forms GUI wrapping scan.exe / scan.py.
  Supports English and Chinese (中文) language toggle.
  No external dependencies — .NET Framework only.
.NOTES
  Run: powershell -ExecutionPolicy Bypass -File scan-gui.ps1
#>

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# ---- Must be set before ANY control is created ----
[System.Windows.Forms.Application]::SetUnhandledExceptionMode("CatchException")
[System.Windows.Forms.Application]::add_ThreadException({
    $err = $_.Exception
    $errMsg = "[FATAL] $($err.Message)`r`n`r`n$($err.StackTrace)"
    try {
        $logDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $PSCommandPath }
        if (-not $logDir) { $logDir = Get-Location }
        $crashLog = Join-Path $logDir "crash-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
        $outText = ""
        try { $outText = $OutputBox.Text } catch { }
        "$errMsg`r`n`r`nOutput at crash:`r`n$outText" | Out-File $crashLog -Encoding UTF8
        [System.Windows.Forms.MessageBox]::Show(
            "$errMsg`r`n`r`nCrash log: $crashLog", "Port Scanner - Error", "OK", "Error")
    } catch {
        [System.Windows.Forms.MessageBox]::Show($errMsg, "Port Scanner - Error", "OK", "Error")
    }
})

# ============================================================
# Thread-safe log queue + UI pump
# ============================================================

$script:LogQueue = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
$script:LogQueueRunning = $false

$script:LogPump = New-Object System.Windows.Forms.Timer
$script:LogPump.Interval = 100
$script:LogPump.add_Tick({
    try {
        while ($script:LogQueue.TryDequeue([ref]"$([string]::empty)")) { }
        $buf = ""
        while ($script:LogQueue.TryDequeue([ref]$buf)) {
            $line = $buf
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            $clean = $line.TrimStart([char]13)
            if (-not $clean) { continue }
            try { Dispatch-Line -Line $clean } catch { }
        }
    } catch { }
})
$script:LogPump.Start()

# ============================================================
# Colors
# ============================================================

$C = @{
    Bg        = [System.Drawing.Color]::FromArgb(26,  26,  28)
    Panel     = [System.Drawing.Color]::FromArgb(34,  34,  38)
    Surface   = [System.Drawing.Color]::FromArgb(42,  42,  48)
    Input     = [System.Drawing.Color]::FromArgb(50,  50,  56)
    Border    = [System.Drawing.Color]::FromArgb(58,  58,  66)
    Text      = [System.Drawing.Color]::FromArgb(222, 222, 222)
    TextDim   = [System.Drawing.Color]::FromArgb(128, 128, 140)
    Accent    = [System.Drawing.Color]::FromArgb(64,  150, 240)
    AccentDim = [System.Drawing.Color]::FromArgb(44,  110, 200)
    Green     = [System.Drawing.Color]::FromArgb(80,  210, 80)
    Yellow    = [System.Drawing.Color]::FromArgb(240, 200, 50)
    Red       = [System.Drawing.Color]::FromArgb(240, 80,  80)
    White     = [System.Drawing.Color]::White
    HeaderBg  = [System.Drawing.Color]::FromArgb(30,  30,  36)
}

# ============================================================
# Fonts
# ============================================================

$F = @{
    Title    = New-Object System.Drawing.Font("Microsoft YaHei UI", 13, [System.Drawing.FontStyle]::Bold)
    Subtitle = New-Object System.Drawing.Font("Microsoft YaHei UI", 8.5)
    Section  = New-Object System.Drawing.Font("Microsoft YaHei UI", 9,  [System.Drawing.FontStyle]::Bold)
    UI       = New-Object System.Drawing.Font("Microsoft YaHei UI", 9)
    UISmall  = New-Object System.Drawing.Font("Microsoft YaHei UI", 7.5)
    Mono     = New-Object System.Drawing.Font("Consolas", 9.5)
    MonoBold = New-Object System.Drawing.Font("Consolas", 9.5, [System.Drawing.FontStyle]::Bold)
    Btn      = New-Object System.Drawing.Font("Microsoft YaHei UI", 9,  [System.Drawing.FontStyle]::Bold)
    Status   = New-Object System.Drawing.Font("Microsoft YaHei UI", 8)
}

# ============================================================
# i18n — all translatable strings
# ============================================================

$T = @{
    en = @{
        Title       = "Port Scanner"
        Subtitle    = "Async TCP/UDP network port scanner"
        TargetGrp   = "Target Settings"
        TargetLbl   = "Targets:"
        TargetHint  = "CIDR (10.0.0.0/24), range (1.1.1.1-1.1.1.254), comma list, or hostname"
        PortsLbl    = "Ports:"
        PortsHint   = "e.g. 80, 1-1024, 22,443,8000-9000"
        ProtoLbl    = "Proto:"
        TcpRadio    = "TCP"
        UdpRadio    = "UDP"
        SettingsGrp = "Scan Settings"
        WorkersLbl  = "Workers:"
        RateLbl     = "Rate:"
        RateHint    = "(0=unlimited)"
        TimeoutLbl  = "Timeout:"
        TimeoutUnit = "s"
        OutputLbl   = "Save to:"
        PresetLbl   = "Presets:"
        PresetCustom= "Custom"
        ScanBtn     = "Start Scan"
        StopBtn     = "Stop"
        ClearBtn    = "Clear"
        SaveLogBtn  = "Save Log"
        OutputTitle = "Output"
        StatusReady = "Ready — configure targets and ports, then click Start Scan"
        StatusScan  = "Scanning..."
        StatusDone  = "Scan complete"
        StatusStop  = "Scan stopped by user"
        ScannerMiss = "Scanner not found — build it first with build.bat"
        NotRunning  = "not running"
        Of          = "of"
        OpenPorts   = "open"
        Presets     = @(
            @{N="Custom"; P=""},
            @{N="Top 20 common";      P="21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080"},
            @{N="Well-known (1-1023)"; P="1-1023"},
            @{N="All TCP (1-65535)";   P="1-65535"},
            @{N="Web services";        P="80,443,8000,8080,8443,8888,9000,9090"},
            @{N="Databases";           P="1433,1521,2375,27017,3306,5432,6379,9200,11211"},
            @{N="Windows / SMB";       P="135,137,138,139,445,3389,5985,5986"},
            @{N="Remote access";       P="22,23,3389,5900,5631"},
            @{N="Mail services";       P="25,110,143,465,587,993,995"}
        )
    }
    zh = @{
        Title       = "端口扫描器"
        Subtitle    = "异步 TCP/UDP 网络端口扫描工具"
        TargetGrp   = "目标设置"
        TargetLbl   = "目标地址:"
        TargetHint  = "支持 CIDR、IP 范围、逗号分隔、域名"
        PortsLbl    = "端口范围:"
        PortsHint   = "例如: 80, 1-1024, 22,443,8000-9000"
        ProtoLbl    = "协议:"
        TcpRadio    = "TCP"
        UdpRadio    = "UDP"
        SettingsGrp = "扫描设置"
        WorkersLbl  = "并发数:"
        RateLbl     = "速率:"
        RateHint    = "(0=不限)"
        TimeoutLbl  = "超时:"
        TimeoutUnit = "秒"
        OutputLbl   = "保存到:"
        PresetLbl   = "预设方案:"
        PresetCustom= "自定义"
        ScanBtn     = "开始扫描"
        StopBtn     = "停止"
        ClearBtn    = "清除"
        SaveLogBtn  = "保存日志"
        OutputTitle = "输出"
        StatusReady = "就绪 — 配置目标和端口，点击开始扫描"
        StatusScan  = "扫描中..."
        StatusDone  = "扫描完成"
        StatusStop  = "扫描已停止"
        ScannerMiss = "未找到扫描器 — 请先运行 build.bat 构建"
        NotRunning  = "未运行"
        Of          = "/"
        OpenPorts   = "开放"
        Presets     = @(
            @{N="自定义"; P=""},
            @{N="常用 20 端口";       P="21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080"},
            @{N="知名端口 (1-1023)";   P="1-1023"},
            @{N="全 TCP (1-65535)";    P="1-65535"},
            @{N="Web 服务";            P="80,443,8000,8080,8443,8888,9000,9090"},
            @{N="数据库";              P="1433,1521,2375,27017,3306,5432,6379,9200,11211"},
            @{N="Windows / SMB";       P="135,137,138,139,445,3389,5985,5986"},
            @{N="远程访问";            P="22,23,3389,5900,5631"},
            @{N="邮件服务";            P="25,110,143,465,587,993,995"}
        )
    }
}

# ============================================================
# State
# ============================================================

$script:Lang       = "en"
$script:ScanProc   = $null
$script:Running    = $false
$script:Scanned    = 0
$script:Total      = 0
$script:OpenCount  = 0

# Capture script root directory at startup (safe to use from any Invoke context)
$script:ScriptRoot = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $PSCommandPath }
if (-not $script:ScriptRoot) { $script:ScriptRoot = Get-Location }

function T { param([string]$Key) return $T[$script:Lang][$Key] }

# ============================================================
# Helpers
# ============================================================

function Find-Scanner {
    $dir = if ($script:ScriptRoot) { $script:ScriptRoot } else { Get-Location }
    $exe = Join-Path $dir "dist\scan.exe"
    if (Test-Path $exe) { return @{ Path = $exe; Type = "exe" } }
    $py = Join-Path $dir "scan.py"
    if (Test-Path $py) {
        $python = Get-Command python -ErrorAction SilentlyContinue
        if (-not $python) { $python = Get-Command python3 -ErrorAction SilentlyContinue }
        if ($python) { return @{ Path = $py; Type = "py"; Python = $python.Source } }
    }
    return $null
}

function New-FlatBtn {
    param($Text, $X, $Y, $W, $H, $Bg, $Fg, $Font=$F.Btn, $Enabled=$true)
    $btn = New-Object System.Windows.Forms.Button
    $btn.Text     = $Text
    $btn.Location  = New-Object System.Drawing.Point($X, $Y)
    $btn.Size      = New-Object System.Drawing.Size($W, $H)
    $btn.BackColor = $Bg
    $btn.ForeColor = $Fg
    $btn.FlatStyle = "Flat"
    $btn.FlatAppearance.BorderSize = 0
    $btn.FlatAppearance.MouseOverBackColor = $Bg  # handled below
    $btn.Font      = $Font
    $btn.Cursor    = [System.Windows.Forms.Cursors]::Hand
    $btn.Enabled   = $Enabled
    $btn.UseVisualStyleBackColor = $false
    $btn.Add_MouseEnter({ $this.BackColor = [System.Drawing.Color]::FromArgb(
        [Math]::Min(255, $this.BackColor.R + 20),
        [Math]::Min(255, $this.BackColor.G + 20),
        [Math]::Min(255, $this.BackColor.B + 20)) })
    $btn.Add_MouseLeave({
        if      ($this -eq $ScanButton)  { $this.BackColor = $C.Accent }
        elseif  ($this -eq $StopButton)  { $this.BackColor = [System.Drawing.Color]::FromArgb(190, 50, 50) }
        elseif  ($this -eq $LangToggle)  { $this.BackColor = $C.Surface }
        else                             { $this.BackColor = $C.Surface }
    })
    return $btn
}

function New-GroupBox {
    param($Text, $X, $Y, $W, $H)
    $g = New-Object System.Windows.Forms.GroupBox
    $g.Text      = $Text
    $g.Font      = $F.Section
    $g.ForeColor = $C.Accent
    $g.Size      = New-Object System.Drawing.Size($W, $H)
    $g.Location  = New-Object System.Drawing.Point($X, $Y)
    return $g
}

function New-Label {
    param($Text, $X, $Y, $W, $H, $Font=$F.UI, $Fg=$C.Text, $Align="MiddleLeft")
    $l = New-Object System.Windows.Forms.Label
    $l.Text      = $Text
    $l.Location  = New-Object System.Drawing.Point($X, $Y)
    $l.Size      = New-Object System.Drawing.Size($W, $H)
    $l.Font      = $Font
    $l.ForeColor = $Fg
    $l.TextAlign = $Align
    return $l
}

function New-TextBox {
    param($Text, $X, $Y, $W, $Font=$F.Mono)
    $t = New-Object System.Windows.Forms.TextBox
    $t.Text        = $Text
    $t.Size        = New-Object System.Drawing.Size($W, 26)
    $t.Location    = New-Object System.Drawing.Point($X, $Y)
    $t.BackColor   = $C.Input
    $t.ForeColor   = $C.Text
    $t.BorderStyle = "FixedSingle"
    $t.Font        = $Font
    return $t
}

function New-Radio {
    param($Text, $X, $Y, $Checked=$false)
    $r = New-Object System.Windows.Forms.RadioButton
    $r.Text      = $Text
    $r.Location  = New-Object System.Drawing.Point($X, $Y)
    $r.Size      = New-Object System.Drawing.Size(52, 22)
    $r.BackColor = $C.Panel
    $r.ForeColor = $C.Text
    $r.Font      = $F.UI
    $r.Checked   = $Checked
    return $r
}

# ============================================================
# Form
# ============================================================

$Form = New-Object System.Windows.Forms.Form
$Form.Text        = "Port Scanner"
$Form.Size        = New-Object System.Drawing.Size(740, 668)
$Form.StartPosition = "CenterScreen"
$Form.FormBorderStyle = "FixedSingle"
$Form.MaximizeBox = $false
$Form.BackColor   = $C.Bg
$Form.ForeColor   = $C.Text
$Form.Font        = $F.UI
$Form.KeyPreview  = $true
$Form.Padding     = New-Object System.Windows.Forms.Padding(0)

# ============================================================
# Header
# ============================================================

$Header = New-Object System.Windows.Forms.Panel
$Header.Size     = New-Object System.Drawing.Size(740, 56)
$Header.Location = New-Object System.Drawing.Point(0, 0)
$Header.BackColor = $C.HeaderBg
$Header.Padding   = New-Object System.Windows.Forms.Padding(0)

$TitleLbl = New-Label "Port Scanner" 18 10 300 28 $F.Title $C.Accent
$TitleLbl.Name = "lblTitle"

$SubLbl = New-Label "Async TCP/UDP network port scanner" 20 36 400 16 $F.Subtitle $C.TextDim
$SubLbl.Name = "lblSubtitle"

# Language toggle
$LangToggle = New-Object System.Windows.Forms.Button
$LangToggle.Text     = "中文"
$LangToggle.Size     = New-Object System.Drawing.Size(46, 28)
$LangToggle.Location = New-Object System.Drawing.Point(676, 14)
$LangToggle.BackColor = $C.Surface
$LangToggle.ForeColor = $C.Text
$LangToggle.FlatStyle = "Flat"
$LangToggle.FlatAppearance.BorderSize = 0
$LangToggle.FlatAppearance.MouseOverBackColor = $C.Border
$LangToggle.Font      = New-Object System.Drawing.Font("Microsoft YaHei UI", 9)
$LangToggle.Cursor    = [System.Windows.Forms.Cursors]::Hand
$LangToggle.UseVisualStyleBackColor = $false
$LangToggle.Add_MouseEnter({ if ($script:Lang -eq "en") { $this.BackColor = $C.Border } else { $this.BackColor = $C.Border } })
$LangToggle.Add_MouseLeave({ $this.BackColor = $C.Surface })

$Header.Controls.AddRange(@($TitleLbl, $SubLbl, $LangToggle))

# ============================================================
# Target Settings Group
# ============================================================

$TargetGrp = New-GroupBox "Target Settings" 14 64 696 106

$TargetLbl  = New-Label "Targets:"    16 26 62 24; $TargetLbl.Name = "lblTarget"
$TargetBox  = New-TextBox "192.168.1.0/24" 80 26 260

$PortsLbl   = New-Label "Ports:"      358 26 58 24; $PortsLbl.Name = "lblPorts"
$PortBox    = New-TextBox "1-1024"    416 26 130

$ProtoLbl   = New-Label "Proto:"      558 26 52 24; $ProtoLbl.Name = "lblProto"
$TcpRadio   = New-Radio "TCP" 612 26 $true
$UdpRadio   = New-Radio "UDP" 612 48 $false

$TargetHint = New-Label "CIDR (10.0.0.0/24), range, comma list, or hostname" 16 72 660 16 $F.UISmall $C.TextDim
$TargetHint.Name = "lblTargetHint"

$TargetGrp.Controls.AddRange(@(
    $TargetLbl, $TargetBox, $TargetHint,
    $PortsLbl, $PortBox,
    $ProtoLbl, $TcpRadio, $UdpRadio
))

# ============================================================
# Scan Settings Group
# ============================================================

$SettingsGrp = New-GroupBox "Scan Settings" 14 178 696 58

$WorkersLbl  = New-Label "Workers:"  16 22 62 24; $WorkersLbl.Name = "lblWorkers"
$WorkersBox  = New-Object System.Windows.Forms.NumericUpDown
$WorkersBox.Minimum = 1; $WorkersBox.Maximum = 10000; $WorkersBox.Value = 500
$WorkersBox.Size     = New-Object System.Drawing.Size(64, 26)
$WorkersBox.Location = New-Object System.Drawing.Point(80, 22)
$WorkersBox.BackColor = $C.Input; $WorkersBox.ForeColor = $C.Text
$WorkersBox.BorderStyle = "FixedSingle"; $WorkersBox.TextAlign = "Left"
$WorkersBox.Font = $F.UI

$RateLbl     = New-Label "Rate:"     160 22 58 24; $RateLbl.Name = "lblRate"
$RateBox     = New-Object System.Windows.Forms.NumericUpDown
$RateBox.Minimum = 0; $RateBox.Maximum = 100000; $RateBox.Value = 0
$RateBox.Size     = New-Object System.Drawing.Size(72, 26)
$RateBox.Location = New-Object System.Drawing.Point(218, 22)
$RateBox.BackColor = $C.Input; $RateBox.ForeColor = $C.Text
$RateBox.BorderStyle = "FixedSingle"; $RateBox.TextAlign = "Left"
$RateBox.Font = $F.UI

$RateHint    = New-Label "(0=unlimited)" 294 24 90 20 $F.UISmall $C.TextDim; $RateHint.Name = "lblRateHint"

$TimeoutLbl  = New-Label "Timeout:" 382 22 58 24; $TimeoutLbl.Name = "lblTimeout"
$TimeoutBox  = New-Object System.Windows.Forms.NumericUpDown
$TimeoutBox.Minimum = [decimal]0.1; $TimeoutBox.Maximum = 60
$TimeoutBox.Value = [decimal]2.0; $TimeoutBox.DecimalPlaces = 1
$TimeoutBox.Increment = [decimal]0.5
$TimeoutBox.Size     = New-Object System.Drawing.Size(54, 26)
$TimeoutBox.Location = New-Object System.Drawing.Point(442, 22)
$TimeoutBox.BackColor = $C.Input; $TimeoutBox.ForeColor = $C.Text
$TimeoutBox.BorderStyle = "FixedSingle"; $TimeoutBox.TextAlign = "Left"
$TimeoutBox.Font = $F.UI

$TimeoutUnit = New-Label "s" 498 24 20 20 $F.UI $C.TextDim; $TimeoutUnit.Name = "lblTimeoutUnit"

$OutputLbl   = New-Label "Save to:" 526 22 58 24; $OutputLbl.Name = "lblOutput"
$SavePathBox = New-TextBox "" 582 22 100

$SettingsGrp.Controls.AddRange(@(
    $WorkersLbl, $WorkersBox,
    $RateLbl, $RateBox, $RateHint,
    $TimeoutLbl, $TimeoutBox, $TimeoutUnit,
    $OutputLbl, $SavePathBox
))

# ============================================================
# Presets + Buttons row
# ============================================================

$PresetLbl  = New-Label "Presets:" 18 248 64 24 $F.UI $C.Text; $PresetLbl.Name = "lblPreset"

$PresetCombo = New-Object System.Windows.Forms.ComboBox
$PresetCombo.Size     = New-Object System.Drawing.Size(170, 26)
$PresetCombo.Location = New-Object System.Drawing.Point(82, 246)
$PresetCombo.BackColor = $C.Input
$PresetCombo.ForeColor = $C.Text
$PresetCombo.FlatStyle = "Popup"
$PresetCombo.DropDownStyle = "DropDownList"
$PresetCombo.Font = $F.UI

$ScanBtn  = New-FlatBtn "Start Scan"   286 243 120 32 $C.Accent $C.White
$ScanBtn.Name = "btnScan"
$StopBtn  = New-FlatBtn "Stop"         414 243 80 32 ([System.Drawing.Color]::FromArgb(190,50,50)) $C.White
$StopBtn.Enabled = $false; $StopBtn.Name = "btnStop"
$ClearBtn = New-FlatBtn "Clear"        500 243 68 32 $C.Surface $C.Text
$ClearBtn.Name = "btnClear"

$LogBtn   = New-FlatBtn "Save Log"    574 243 72 32 $C.Surface $C.Text $F.UI
$LogBtn.Name = "btnLog"

$BrowseBtn = New-FlatBtn "..." 686 200 24 24 $C.Surface $C.Text $F.UI

# Separator line
$SepLine = New-Object System.Windows.Forms.Label
$SepLine.Size     = New-Object System.Drawing.Size(696, 1)
$SepLine.Location = New-Object System.Drawing.Point(18, 285)
$SepLine.BackColor = $C.Border
$SepLine.Text = ""

# ============================================================
# Output area
# ============================================================

$OutputTitle = New-Label "Output" 18 294 120 20 $F.Section $C.Accent
$OutputTitle.Name = "lblOutputTitle"

$OutputBox = New-Object System.Windows.Forms.RichTextBox
$OutputBox.ReadOnly   = $true
$OutputBox.BackColor  = [System.Drawing.Color]::FromArgb(20, 20, 24)
$OutputBox.ForeColor  = $C.Text
$OutputBox.Font       = $F.Mono
$OutputBox.Size       = New-Object System.Drawing.Size(696, 260)
$OutputBox.Location   = New-Object System.Drawing.Point(16, 316)
$OutputBox.BorderStyle = "None"
$OutputBox.WordWrap   = $true
$OutputBox.ScrollBars = "Vertical"
$OutputBox.DetectUrls = $false

# ============================================================
# Progress bar
# ============================================================

$ProgressBar = New-Object System.Windows.Forms.ProgressBar
$ProgressBar.Size     = New-Object System.Drawing.Size(586, 8)
$ProgressBar.Location = New-Object System.Drawing.Point(16, 588)
$ProgressBar.Style    = "Continuous"
$ProgressBar.BackColor = $C.Input
$ProgressBar.ForeColor = $C.Accent

$ProgressPct = New-Label "" 610 584 90 16 $F.Status $C.TextDim
$ProgressPct.TextAlign = "MiddleRight"

# ============================================================
# Status bar
# ============================================================

$StatusLbl = New-Label "Ready" 18 608 540 20 $F.Status $C.TextDim
$StatusLbl.Name = "lblStatus"

$StatusTimer = New-Label "" 558 608 140 20 $F.Status $C.TextDim
$StatusTimer.TextAlign = "MiddleRight"

# ============================================================
# Form control assembly
# ============================================================

$Form.Controls.AddRange(@(
    $Header,
    $TargetGrp, $SettingsGrp,
    $PresetLbl, $PresetCombo,
    $ScanBtn, $StopBtn, $ClearBtn, $LogBtn, $BrowseBtn,
    $SepLine, $OutputTitle, $OutputBox,
    $ProgressBar, $ProgressPct,
    $StatusLbl, $StatusTimer
))

# ============================================================
# Language toggle
# ============================================================

function Apply-Language {
    $l = $script:Lang
    $d = $T[$l]

    $Form.Text = $d.Title
    $TitleLbl.Text = $d.Title
    $SubLbl.Text  = $d.Subtitle
    $LangToggle.Text = if ($l -eq "en") { "中文" } else { "EN" }

    $TargetGrp.Text  = $d.TargetGrp
    $TargetLbl.Text  = $d.TargetLbl
    $TargetHint.Text = $d.TargetHint
    $PortsLbl.Text   = $d.PortsLbl
    $ProtoLbl.Text   = $d.ProtoLbl
    $TcpRadio.Text   = $d.TcpRadio
    $UdpRadio.Text   = $d.UdpRadio

    $SettingsGrp.Text  = $d.SettingsGrp
    $WorkersLbl.Text   = $d.WorkersLbl
    $RateLbl.Text      = $d.RateLbl
    $RateHint.Text     = $d.RateHint
    $TimeoutLbl.Text   = $d.TimeoutLbl
    $TimeoutUnit.Text  = $d.TimeoutUnit
    $OutputLbl.Text    = $d.OutputLbl

    $PresetLbl.Text   = $d.PresetLbl
    $ScanBtn.Text     = $d.ScanBtn
    $StopBtn.Text     = $d.StopBtn
    $ClearBtn.Text    = $d.ClearBtn
    $LogBtn.Text      = $d.SaveLogBtn
    $OutputTitle.Text = $d.OutputTitle

    # Repopulate presets
    $selected = $PresetCombo.SelectedIndex
    $PresetCombo.Items.Clear()
    foreach ($p in $d["Presets"]) { [void]$PresetCombo.Items.Add($p["N"]) }
    $PresetCombo.SelectedIndex = [Math]::Min($selected, $PresetCombo.Items.Count - 1)
    if ($PresetCombo.SelectedIndex -lt 0) { $PresetCombo.SelectedIndex = 0 }

    # Status
    if ($script:Running) {
        $StatusLbl.Text = $d.StatusScan
    } else {
        $StatusLbl.Text = $d.StatusReady
    }
}

$LangToggle.Add_Click({
    $script:Lang = if ($script:Lang -eq "en") { "zh" } else { "en" }
    Apply-Language
})

# ============================================================
# Output helpers (thread-safe)
# ============================================================

function Append-Text {
    param([string]$Line, [string]$Color="Default")
    $box = $OutputBox
    try {
        $syncCtx = [System.Threading.SynchronizationContext]::Current
        if ($null -ne $syncCtx -and $box.InvokeRequired) {
            $syncCtx.Post({
                param($l, $c, $b, $cmap, $cf, $ct, $cs, $cc, $ca, $css)
                $fg = $cmap[$c]
                $b.SelectionStart  = $b.TextLength
                $b.SelectionLength = 0
                $b.SelectionColor  = $fg
                $b.AppendText($l + "`r`n")
                $b.ScrollToCaret()
            }, @($Line, $Color, $box, $cmap, $C.Text, $C.Green, $C.Yellow, $C.Red, $C.Accent, $C.TextDim))
        } else {
            $cmap = @{
                Default = $C.Text; Open = $C.Green; Warn = $C.Yellow
                Error = $C.Red; Accent = $C.Accent; Dim = $C.TextDim
            }
            $fg = $cmap[$Color]
            $box.SelectionStart  = $box.TextLength
            $box.SelectionLength = 0
            $box.SelectionColor  = $fg
            $box.AppendText($Line + "`r`n")
            $box.ScrollToCaret()
        }
    } catch {
        Write-Error "[Append-Text] $($_.Exception.Message)"
    }
}

function Update-Bar {
    param([int]$Scanned, [int]$Total)
    if ($ProgressBar.InvokeRequired) {
        $ProgressBar.Invoke([Action[int,int]]{ param($s,$t) Update-Bar -Scanned $s -Total $t },
                            [object[]]@($Scanned, $Total))
        return
    }
    $script:Scanned = $Scanned; $script:Total = $Total
    if ($Total -gt 0) {
        $ProgressBar.Maximum = $Total
        $ProgressBar.Value   = [Math]::Min($Scanned, $Total)
        $ProgressPct.Text    = "$([Math]::Round(100 * $Scanned / $Total, 1))%"
    }
}

function Set-StatusMsg {
    param([string]$Text, [string]$Color="Normal")
    if ($StatusLbl.InvokeRequired) {
        $StatusLbl.Invoke([Action[string,string]]{ param($t,$c) Set-StatusMsg -Text $t -Color $c },
                          [object[]]@($Text, $Color))
        return
    }
    $StatusLbl.Text = $Text
    switch ($Color) {
        "Normal" { $StatusLbl.ForeColor = $C.TextDim }
        "Active" { $StatusLbl.ForeColor = $C.Accent }
        "Open"   { $StatusLbl.ForeColor = $C.Green }
        "Error"  { $StatusLbl.ForeColor = $C.Red }
    }
}

function Set-TimerText {
    param([string]$Text)
    if ($StatusTimer.InvokeRequired) {
        $StatusTimer.Invoke([Action[string]]{ param($t) Set-TimerText -Text $t },
                            [object[]]@($Text))
        return
    }
    $StatusTimer.Text = $Text
}

function Dispatch-Line {
    param([string]$Line)
    # All UI access from the UI thread via $Form.Invoke
    $Form.Invoke([Action[string]]{
        param($l)
        try {
            if ($l -match '^STDERR:(.+)') { $l = "  [stderr] $($Matches[1])" }
            $d = $T[$script:Lang]
            $cmap = @{
                Default = $C.Text; Open = $C.Green; Warn = $C.Yellow
                Error = $C.Red; Accent = $C.Accent; Dim = $C.TextDim
            }

            if ($l -match '^\[OPEN\]\s+(.+)') {
                $OutputBox.SelectionColor = $C.Green
                $OutputBox.AppendText("$l`r`n")
                $OutputBox.ScrollToCaret()
                $script:OpenCount++
                $StatusLbl.Text = "[$($d.OpenPorts)] $($Matches[1])"
                $StatusLbl.ForeColor = $C.Green
                return
            }
            if ($l -match '^\[SCAN\]\s+(\d+)/(\d+)\s+\((\d+\.?\d*)%\)\s+\|\s+open:\s+(\d+)') {
                $s = [int]$Matches[1]; $t = [int]$Matches[2]
                $script:Scanned = $s; $script:Total = $t
                if ($t -gt 0) {
                    $ProgressBar.Maximum = $t
                    $ProgressBar.Value = [Math]::Min($s, $t)
                    $ProgressPct.Text = "$([Math]::Round(100 * $s / $t, 1))%"
                }
                $StatusTimer.Text = "$s $($d.Of) $t"
                $StatusLbl.Text = "$($d.StatusScan) $($Matches[3])% | $($d.OpenPorts): $($Matches[4])"
                $StatusLbl.ForeColor = $C.Accent
                return
            }
            if ($l -match '^={3,}') { $fg = $C.Accent }
            elseif ($l -match '^\s{2}.*:\s+') { $fg = $C.TextDim }
            else { $fg = $cmap["Default"] }
            $OutputBox.SelectionColor = $fg
            $OutputBox.AppendText("$l`r`n")
            $OutputBox.ScrollToCaret()
        } catch { }
    }, @($Line))
}

# ============================================================
# Process output handler (dispatch only, no direct UI from thread pool)
# ============================================================

function Handle-Line {
    param([string]$Line)
    # Enqueue to UI thread
    $script:LogQueue.Enqueue($Line)
}

# ============================================================
# Scan: start / stop / clear
# ============================================================

$script:_Watchdog = $null

function Start-Scan {
    if ($script:Running) { return }
    $d = $T[$script:Lang]

    $target = $TargetBox.Text.Trim()
    $ports  = $PortBox.Text.Trim()

    if (-not $target) {
        [System.Windows.Forms.MessageBox]::Show(
            $(if ($script:Lang -eq "zh") { "请输入目标地址。" } else { "Please enter target IP(s)." }),
            "Port Scanner", "OK", "Warning") | Out-Null
        return
    }
    if (-not $ports) {
        [System.Windows.Forms.MessageBox]::Show(
            $(if ($script:Lang -eq "zh") { "请输入端口范围。" } else { "Please enter port(s) to scan." }),
            "Port Scanner", "OK", "Warning") | Out-Null
        return
    }

    $scanner = Find-Scanner
    if (-not $scanner) {
        Append-Text "[ERROR] $($d.ScannerMiss)" "Error"
        if ($script:Lang -eq "zh") {
            Append-Text "        请先运行 build.bat 构建 scan.exe，或确保已安装 Python。" "Dim"
        } else {
            Append-Text "        Run build.bat to create scan.exe, or ensure Python is installed." "Dim"
        }
        return
    }

    # Clear
    $OutputBox.Clear()
    $script:Scanned   = 0
    $script:Total     = 0
    $script:OpenCount = 0
    $ProgressBar.Value = 0
    $ProgressPct.Text  = ""

    Append-Text ("=" * 52) "Accent"
    Append-Text "  $($d.Title) v1.0" "Accent"
    Append-Text ("=" * 52) "Accent"
    Append-Text "  $($d.TargetLbl) $target" "Dim"
    Append-Text "  $($d.PortsLbl)  $ports" "Dim"
    Append-Text "  $($d.ProtoLbl)   $(if ($TcpRadio.Checked) {$d.TcpRadio} else {$d.UdpRadio})" "Dim"
    Append-Text "  $($d.WorkersLbl)  $($WorkersBox.Value)" "Dim"
    Append-Text "  $($d.RateLbl)     $(if ($RateBox.Value -gt 0) {"$($RateBox.Value) conn/s"} else {$($d.RateHint)})" "Dim"
    Append-Text "  $($d.TimeoutLbl)  $($TimeoutBox.Value)$($d.TimeoutUnit)" "Dim"
    if ($SavePathBox.Text.Trim()) {
        Append-Text "  $($d.OutputLbl) $($SavePathBox.Text.Trim())" "Dim"
    }
    Append-Text ("=" * 52) "Accent"
    Append-Text "" "Default"

    # Args — scanner generates its own log via -l, GUI also saves via Exited event
    $args = @("-t", $target, "-p", $ports, "-l")
    if ($UdpRadio.Checked) { $args += "--udp" }
    $args += "-w", [string]$WorkersBox.Value
    $args += "-r", [string]$RateBox.Value
    $args += "-T", [string]$TimeoutBox.Value
    if ($SavePathBox.Text.Trim()) { $args += "-o", $SavePathBox.Text.Trim() }

    if ($scanner.Type -eq "exe") {
        $cmdPath = $scanner.Path; $cmdArgs = $args
    } else {
        $cmdPath = $scanner.Python; $cmdArgs = @($scanner.Path) + $args
    }

    # Process
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName               = $cmdPath
    $psi.Arguments              = $cmdArgs -join " "
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardInput  = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.CreateNoWindow         = $true
    $psi.WorkingDirectory       = $script:ScriptRoot

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $proc.EnableRaisingEvents = $true

    $proc.add_OutputDataReceived({
        try {
            $data = $EventArgs.Data
            if (-not [string]::IsNullOrEmpty($data)) {
                $script:LogQueue.Enqueue($data)
            }
        } catch { }
    })
    $proc.add_ErrorDataReceived({
        try {
            $data = $EventArgs.Data
            if (-not [string]::IsNullOrEmpty($data)) {
                $script:LogQueue.Enqueue("STDERR:$data")
            }
        } catch { }
    })
    $proc.add_Exited({
        $script:Running = $false
        $code = $script:ScanProc.ExitCode
        $scanned = $script:Scanned; $openCount = $script:OpenCount; $total = $script:Total
        try {
            $Form.Invoke([Action]{
                $ProgressBar.Style = "Continuous"
                if ($total -gt 0) {
                    $ProgressBar.Value = [Math]::Min($scanned, $total)
                    $ProgressPct.Text = "100%"
                }
                Set-Running $false
                if ($code -ne 0) {
                    try { $StatusLbl.Text = "$($T[$script:Lang].StatusDone) (exit $code)" } catch {}
                    try { $StatusLbl.ForeColor = $C.Red } catch {}
                } else {
                    try { $StatusLbl.Text = "$($T[$script:Lang].StatusDone) — $scanned ports, $openCount open" } catch {}
                    try { $StatusLbl.ForeColor = $C.Accent } catch {}
                }
            })
        } catch {
            try { $Form.Invoke([Action]{ Set-Running $false }) } catch {}
        }
    })

    try {
        $proc.Start() | Out-Null
        $script:ScanProc = $proc
        $script:Running  = $true
        $proc.BeginOutputReadLine()
        $proc.BeginErrorReadLine()
        Set-Running $true
        Set-StatusMsg $d.StatusScan "Active"

        $w = New-Object System.Windows.Forms.Timer
        $w.Interval = 250
        $script:_Watchdog = $w
        $w.add_Tick({
            if ($script:ScanProc -and $script:ScanProc.HasExited) {
                $this.Stop(); $this.Dispose()
            }
        })
        $w.Start()
    } catch {
        Append-Text "[ERROR] Failed to start: $_" "Error"
        Set-Running $false
        $script:Running = $false
    }
}

function Stop-Scan {
    if (-not $script:Running -or -not $script:ScanProc) { return }
    try { if (-not $script:ScanProc.HasExited) { $script:ScanProc.Kill() } } catch {}
    $script:Running = $false
    Append-Text "" "Default"
    Append-Text "[STOPPED] $($T[$script:Lang].StatusStop)" "Warn"
    Set-StatusMsg $T[$script:Lang].StatusStop "Normal"
    Set-Running $false
}

function Save-Log {
    $logDir = if ($script:ScriptRoot) { $script:ScriptRoot } else { Get-Location }
    $ts = Get-Date -Format "yyyyMMdd-HHmmss"
    $logPath = Join-Path $logDir "scan-$ts.log"
    try {
        $OutputBox.Text | Out-File $logPath -Encoding UTF8
        Append-Text "`r`n[LOG] Saved: $logPath" "Accent"
        Set-StatusMsg "Log saved: $logPath" "Active"
        return $logPath
    } catch {
        try {
            Append-Text "[ERROR] Failed to save log: $_" "Error"
        } catch {
            Write-Error "Failed to save log: $_"
        }
        return $null
    }
}

function Clear-Output {
    $OutputBox.Clear()
    $ProgressBar.Value = 0
    $ProgressPct.Text  = ""
    $StatusTimer.Text  = ""
    $script:Scanned    = 0
    $script:Total      = 0
    $script:OpenCount  = 0
    Set-StatusMsg $T[$script:Lang].StatusReady "Normal"
}

function Set-Running {
    param([bool]$Running)
    if ($ScanBtn.InvokeRequired) {
        $ScanBtn.Invoke([Action[bool]]{ param($r) Set-Running -Running $r },
                        [object[]]@($Running))
        return
    }
    $ScanBtn.Enabled      = -not $Running
    $StopBtn.Enabled      = $Running
    $TargetBox.Enabled    = -not $Running
    $PortBox.Enabled      = -not $Running
    $TcpRadio.Enabled     = -not $Running
    $UdpRadio.Enabled     = -not $Running
    $WorkersBox.Enabled   = -not $Running
    $RateBox.Enabled      = -not $Running
    $TimeoutBox.Enabled   = -not $Running
    $SavePathBox.Enabled  = -not $Running
    $BrowseBtn.Enabled    = -not $Running
    $PresetCombo.Enabled  = -not $Running
}

# ============================================================
# Event wiring
# ============================================================

$ScanBtn.Add_Click({ Start-Scan })
$StopBtn.Add_Click({ Stop-Scan })
$ClearBtn.Add_Click({ Clear-Output })
$LogBtn.Add_Click({ Save-Log })

$PresetCombo.Add_SelectedIndexChanged({
    try {
        $idx = $PresetCombo.SelectedIndex
        $presets = $T[$script:Lang]["Presets"]
        if ($presets -and $idx -gt 0 -and $idx -lt $presets.Count) {
            $item = $presets[$idx]
            $PortBox.Text = $item["P"]
            $PresetCombo.SelectedIndex = 0
        }
    } catch {
        Append-Text "[ERROR] Preset handler: $_" "Error"
    }
})

$BrowseBtn.Add_Click({
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = "CSV (*.csv)|*.csv|All (*.*)|*.*"
    $sfd.DefaultExt = "csv"
    $sfd.Title = if ($script:Lang -eq "zh") { "保存扫描结果..." } else { "Save scan results..." }
    if ($sfd.ShowDialog() -eq "OK") { $SavePathBox.Text = $sfd.FileName }
})

$Form.Add_KeyDown({
    if ($_.KeyCode -eq "F5" -and -not $script:Running) { Start-Scan }
    if ($_.KeyCode -eq "Escape" -and $script:Running)  { Stop-Scan }
})

$Form.Add_FormClosing({
    if ($script:Running) { Stop-Scan }
    if ($script:_Watchdog) { $script:_Watchdog.Dispose() }
})

# ============================================================
# Startup
# ============================================================

$scanner = Find-Scanner
if (-not $scanner) {
    $msg = $T.en.ScannerMiss
    $OutputBox.Text = @"
[WARNING] $msg

Expected locations (relative to this script):
  - dist\scan.exe  (built with build.bat)
  - scan.py         (requires Python 3.8+)

To build scan.exe:
  1. Install Python 3.8+
  2. Run build.bat

Or run directly with Python:
  python scan.py -t <targets> -p <ports>
"@
    $StatusLbl.Text = $msg
    $StatusLbl.ForeColor = $C.Red
    $ScanBtn.Enabled = $false
} else {
    $StatusLbl.Text = $T.en.StatusReady
}

# Populate presets initially
foreach ($p in $T["en"]["Presets"]) { [void]$PresetCombo.Items.Add($p["N"]) }
$PresetCombo.SelectedIndex = 0

# Show form
[System.Windows.Forms.Application]::EnableVisualStyles()
[System.Windows.Forms.Application]::Run($Form)
