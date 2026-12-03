using System.Diagnostics;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace Kestrel.Setup;

public sealed class InstallerForm : Form
{
    private readonly InstallerEngine engine=new();
    private readonly InstallerCheckBox desktop=new() { Text="Desktop shortcut", Checked=true, AutoSize=true,BackColor=Color.FromArgb(11,16,24) };
    private readonly InstallerCheckBox path=new() { Text="Add CLI to PATH", Checked=true, AutoSize=true,BackColor=Color.FromArgb(11,16,24) };
    private readonly InstallerCheckBox agreement=new() { Text="I agree to Apache License 2.0",Checked=false,AutoSize=true,BackColor=Color.FromArgb(11,16,24),Name="licenseAgreement" };
    private bool licenseReviewed;
    private readonly InstallerButton install=new() { Text="Install", Width=150, Height=42,Accent=true };
    private readonly InstallerButton open=new() { Text="Open Kestrel", Width=150, Height=42, Visible=false,Accent=true };
    private readonly InstallerButton cancel=new() { Text="Cancel", Width=110, Height=42,Visible=false };
    private readonly Label status=new() { Text="Ready", AutoSize=false,AutoEllipsis=true,Height=44,Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft,BackColor=Color.FromArgb(11,16,24) };
    private readonly InstallerProgress progress=new() { Height=5, Dock=DockStyle.Top };
    private readonly InstallerCanvas canvas=new() { Dock=DockStyle.Fill,Padding=new Padding(1) };
    private readonly System.Windows.Forms.Timer animation=new() { Interval=33 };
    private readonly ToolTip hints=new();
    private bool closeAfterCancel;
    private readonly bool uninstall;
    private CancellationTokenSource? operation;
    private string? executable;

    [DllImport("user32.dll")] private static extern bool ReleaseCapture();
    [DllImport("user32.dll")] private static extern nint SendMessage(nint handle,uint message,nint wparam,nint lparam);

    public InstallerForm(bool uninstall=false)
    {
        this.uninstall=uninstall;
        Text=uninstall?"Remove Kestrel":"Kestrel Setup";
        FormBorderStyle=FormBorderStyle.None;ControlBox=false;MaximizeBox=false;MinimizeBox=false;
        ClientSize=new Size(740,610);MinimumSize=new Size(700,590);DoubleBuffered=true;
        StartPosition=FormStartPosition.CenterScreen;BackColor=Color.FromArgb(11,16,24);ForeColor=Color.FromArgb(224,233,241);
        Font=new Font("Segoe UI",10);MaximizeBox=false;AutoScaleMode=AutoScaleMode.Dpi;
        using var iconStream=typeof(InstallerForm).Assembly.GetManifestResourceStream("Kestrel.ico");
        if(iconStream!=null) { using var source=new Icon(iconStream);Icon=(Icon)source.Clone(); }
        Controls.Add(canvas);
        var main=new TableLayoutPanel { Dock=DockStyle.Fill,BackColor=Color.FromArgb(11,16,24),Padding=new Padding(38,22,38,24), ColumnCount=1, RowCount=8 };
        main.RowStyles.Add(new RowStyle(SizeType.Absolute,76));main.RowStyles.Add(new RowStyle(SizeType.Absolute,36));
        main.RowStyles.Add(new RowStyle(SizeType.Absolute,76));main.RowStyles.Add(new RowStyle(SizeType.Absolute,76));
        main.RowStyles.Add(new RowStyle(SizeType.Percent,100));main.RowStyles.Add(new RowStyle(SizeType.Absolute,44));
        main.RowStyles.Add(new RowStyle(SizeType.Absolute,12));main.RowStyles.Add(new RowStyle(SizeType.Absolute,56));
        var brand=new FlowLayoutPanel { Dock=DockStyle.Fill, WrapContents=false,BackColor=Color.FromArgb(11,16,24) };
        brand.Controls.Add(new PictureBox { Image=Icon?.ToBitmap(),BackColor=Color.FromArgb(11,16,24), SizeMode=PictureBoxSizeMode.Zoom, Size=new Size(52,52), Margin=new Padding(0,3,16,0) });
        brand.Controls.Add(new Label { Text="KESTREL", Font=new Font("Segoe UI",28,FontStyle.Bold), ForeColor=Color.FromArgb(173,234,227),AutoSize=true,BackColor=Color.FromArgb(11,16,24),Margin=new Padding(0,2,0,0) });
        main.Controls.Add(brand);
        main.Controls.Add(new Label { Text=uninstall?"Uninstall":"Recovery workbench",Dock=DockStyle.Fill,BackColor=Color.FromArgb(11,16,24),ForeColor=Color.FromArgb(142,166,184),Font=new Font("Segoe UI",11) });
        var location=new Panel { Dock=DockStyle.Fill, BackColor=Color.FromArgb(22,30,42), Padding=new Padding(14,9,14,9) };
        location.Controls.Add(new TextBox { Text=InstallerEngine.DefaultRoot,ReadOnly=true,BorderStyle=BorderStyle.None,BackColor=location.BackColor,ForeColor=Color.FromArgb(214,229,238),Dock=DockStyle.Bottom });
        location.Controls.Add(new Label { Text="Location",AutoSize=true,ForeColor=Color.FromArgb(132,153,172),Dock=DockStyle.Top });main.Controls.Add(location);
        var options=new FlowLayoutPanel { Dock=DockStyle.Fill,BackColor=Color.FromArgb(11,16,24), FlowDirection=FlowDirection.TopDown, Padding=new Padding(0,9,0,0) };
        options.Controls.Add(desktop);options.Controls.Add(path);options.Visible=!uninstall;main.Controls.Add(options);
        var licensePanel=new FlowLayoutPanel { Dock=DockStyle.Fill,FlowDirection=FlowDirection.TopDown,BackColor=Color.FromArgb(11,16,24),Padding=new Padding(0,8,0,0) };
        var readLicense=new LinkLabel { Text="Read license and credits",AutoSize=true,LinkColor=Color.FromArgb(139,201,213),ActiveLinkColor=Color.FromArgb(183,238,238),VisitedLinkColor=Color.FromArgb(139,201,213),Margin=new Padding(0,0,0,10) };
        readLicense.LinkClicked+=(_,_)=>ReviewLicense();
        agreement.CheckedChanged+=(_,_)=>{ if(agreement.Checked&&!licenseReviewed)ReviewLicense();UpdateAgreement(); };
        licensePanel.Controls.Add(readLicense);licensePanel.Controls.Add(agreement);
        licensePanel.Controls.Add(new Label { Text="GitHub · nexaridev/Kestrel",AutoSize=true,ForeColor=Color.FromArgb(113,139,159),Margin=new Padding(0,12,0,0),Font=new Font("Segoe UI",9) });
        if(uninstall)licensePanel.Visible=false;
        main.Controls.Add(licensePanel);
        main.Controls.Add(status);main.Controls.Add(progress);
        var buttons=new FlowLayoutPanel { Dock=DockStyle.Fill,FlowDirection=FlowDirection.RightToLeft,WrapContents=false,BackColor=Color.FromArgb(11,16,24) };
        buttons.Controls.Add(install);buttons.Controls.Add(open);buttons.Controls.Add(cancel);main.Controls.Add(buttons);
        canvas.Controls.Add(main);canvas.Controls.Add(CreateTitlebar());
        foreach(Button button in new Button[]{install,open,cancel})
        {
            button.FlatStyle=FlatStyle.Flat;button.FlatAppearance.BorderColor=Color.FromArgb(55,75,94);
            button.ForeColor=ForeColor;button.Margin=new Padding(8,8,0,0);
        }
        install.Click+=async(_,_)=>await RunAsync();open.Click+=(_,_)=>LaunchInstalled();
        cancel.Click+=(_,_)=>{ if(operation!=null)operation.Cancel();else Close(); };
        FormClosing+=(_,e)=>{ if(operation!=null) { closeAfterCancel=true;operation.Cancel();e.Cancel=true;status.Text="Stopping…"; } };
        if(uninstall) { install.Text="Uninstall";desktop.Enabled=false;path.Enabled=false;status.Text="Your modified files will be kept."; }
        else if(engine.ReadState() is not null) { install.Text="Update / repair";status.Text="Kestrel is installed."; }
        animation.Tick+=(_,_)=>{ if(WindowState==FormWindowState.Minimized)return;progress.Advance(); };
        Shown+=(_,_)=>animation.Start();FormClosed+=(_,_)=>animation.Stop();SizeChanged+=(_,_)=>ApplyFrame();ApplyFrame();
        AcceptButton=install;CancelButton=cancel;ActiveControl=install;
        KeyPreview=true;KeyDown+=(_,e)=>{ if(e.KeyCode==Keys.Escape)Close(); };
        UpdateAgreement();
    }

    private void ReviewLicense()
    {
        using var dialog=new LicenseDialog();
        if(dialog.ShowDialog(this)==DialogResult.OK) { licenseReviewed=true;agreement.Checked=true; }
        else if(!licenseReviewed)agreement.Checked=false;
        UpdateAgreement();
    }
    private void UpdateAgreement()=>install.Enabled=operation is null&&(uninstall||licenseReviewed&&agreement.Checked);

    private Panel CreateTitlebar()
    {
        var titlebar=new Panel { Dock=DockStyle.Top,Height=42,BackColor=Color.FromArgb(11,16,24),Padding=new Padding(16,0,0,0) };
        var caption=new Label { Text="Kestrel setup",Dock=DockStyle.Fill,TextAlign=ContentAlignment.MiddleLeft,ForeColor=Color.FromArgb(128,149,170),BackColor=Color.FromArgb(11,16,24),Font=new Font("Segoe UI",9) };
        titlebar.Controls.Add(caption);
        var close=WindowButton("×","windowClose","Close",Color.FromArgb(161,53,73));
        var minimize=WindowButton("−","windowMinimize","Minimize",Color.FromArgb(31,47,66));
        close.Click+=(_,_)=>Close();minimize.Click+=(_,_)=>WindowState=FormWindowState.Minimized;
        titlebar.Controls.Add(minimize);titlebar.Controls.Add(close);
        MouseEventHandler drag=(_,e)=>{ if(e.Button==MouseButtons.Left) { ReleaseCapture();SendMessage(Handle,0xA1,2,0); } };
        titlebar.MouseDown+=drag;caption.MouseDown+=drag;return titlebar;
    }
    private Button WindowButton(string text,string name,string tooltip,Color hover)
    {
        var button=new Button { Text=text,Name=name,AccessibleName=tooltip,Dock=DockStyle.Right,Width=46,FlatStyle=FlatStyle.Flat,BackColor=Color.FromArgb(12,19,29),ForeColor=Color.FromArgb(166,188,205),Font=new Font("Segoe UI",13),TabStop=false,Cursor=Cursors.Hand,UseVisualStyleBackColor=false };
        button.FlatAppearance.BorderSize=0;button.FlatAppearance.MouseOverBackColor=hover;button.FlatAppearance.MouseDownBackColor=hover;hints.SetToolTip(button,tooltip);return button;
    }
    private void ApplyFrame()
    {
        if(Width<2||Height<2)return;
        using var shape=Shapes.Rounded(new RectangleF(0,0,Width,Height),14);
        Region? previous=Region;Region=new Region(shape);previous?.Dispose();
    }
    protected override void Dispose(bool disposing)
    {
        if(disposing) { animation.Dispose();hints.Dispose(); }
        base.Dispose(disposing);
    }

    private async Task RunAsync()
    {
        operation=new CancellationTokenSource();install.Enabled=false;desktop.Enabled=false;path.Enabled=false;agreement.Enabled=false;cancel.Text="Cancel";cancel.Visible=true;
        try
        {
            if(uninstall)
            {
                int preserved=await Task.Run(engine.Uninstall);
                status.Text=preserved>0?"Uninstalled. Modified files were kept.":"Uninstalled.";
            }
            else
            {
                var state=await engine.InstallLatestAsync(new(path.Checked,desktop.Checked,licenseReviewed&&agreement.Checked),new Progress<InstallProgress>(p=>{progress.Value=Math.Clamp(p.Percent,0,100);status.Text=p.Message;}),operation.Token);
                executable=Path.Combine(engine.Root,state.Package,"Kestrel.exe");open.Visible=true;
                status.Text="Installed.";
            }
            progress.Value=100;install.Visible=false;
        }
        catch(OperationCanceledException) { status.Text="Cancelled.";install.Enabled=true; }
        catch(Exception error) { status.Text=error.Message;hints.SetToolTip(status,error.ToString());install.Enabled=true; }
        finally { operation.Dispose();operation=null;desktop.Enabled=!uninstall;path.Enabled=!uninstall;agreement.Enabled=!uninstall;cancel.Visible=false;UpdateAgreement();if(closeAfterCancel)BeginInvoke(Close); }
    }
    private void LaunchInstalled()
    {
        if(executable is not null)Process.Start(new ProcessStartInfo(executable) { UseShellExecute=true,WorkingDirectory=Path.GetDirectoryName(executable) });
    }
}
