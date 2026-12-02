using System.Diagnostics;
using System.Drawing.Drawing2D;

namespace Kestrel.Setup;

public sealed class InstallerForm : Form
{
    private readonly InstallerEngine engine=new();
    private readonly CheckBox desktop=new() { Text="Add desktop shortcut", Checked=true, AutoSize=true };
    private readonly CheckBox path=new() { Text="Add CLI to my user PATH", Checked=true, AutoSize=true };
    private readonly Button install=new() { Text="Install Kestrel", Width=170, Height=42 };
    private readonly Button open=new() { Text="Open Kestrel", Width=145, Height=42, Visible=false };
    private readonly Button cancel=new() { Text="Close", Width=110, Height=42 };
    private readonly Label status=new() { Text="Ready to install from GitHub.", AutoSize=false, Height=48, Dock=DockStyle.Top };
    private readonly ProgressBar progress=new() { Height=7, Dock=DockStyle.Top, Style=ProgressBarStyle.Continuous };
    private readonly bool uninstall;
    private CancellationTokenSource? operation;
    private string? executable;

    public InstallerForm(bool uninstall=false)
    {
        this.uninstall=uninstall;
        Text=uninstall?"Remove Kestrel":"Kestrel Setup";
        ClientSize=new Size(720,570);MinimumSize=new Size(650,600);
        StartPosition=FormStartPosition.CenterScreen;BackColor=Color.FromArgb(11,16,24);ForeColor=Color.FromArgb(224,233,241);
        Font=new Font("Segoe UI",10);MaximizeBox=false;AutoScaleMode=AutoScaleMode.Dpi;
        using var iconStream=typeof(InstallerForm).Assembly.GetManifestResourceStream("Kestrel.ico");
        if(iconStream!=null) { using var source=new Icon(iconStream);Icon=(Icon)source.Clone(); }
        var main=new TableLayoutPanel { Dock=DockStyle.Fill, Padding=new Padding(32), ColumnCount=1, RowCount=8 };
        main.RowStyles.Add(new RowStyle(SizeType.Absolute,84));main.RowStyles.Add(new RowStyle(SizeType.Absolute,62));
        main.RowStyles.Add(new RowStyle(SizeType.Absolute,80));main.RowStyles.Add(new RowStyle(SizeType.Absolute,72));
        main.RowStyles.Add(new RowStyle(SizeType.Percent,100));main.RowStyles.Add(new RowStyle(SizeType.Absolute,48));
        main.RowStyles.Add(new RowStyle(SizeType.Absolute,14));main.RowStyles.Add(new RowStyle(SizeType.Absolute,54));
        var brand=new FlowLayoutPanel { Dock=DockStyle.Fill, WrapContents=false };
        brand.Controls.Add(new PictureBox { Image=Icon?.ToBitmap(), SizeMode=PictureBoxSizeMode.Zoom, Size=new Size(58,58), Margin=new Padding(0,3,16,0) });
        brand.Controls.Add(new Label { Text="KESTREL", Font=new Font("Segoe UI",27,FontStyle.Bold), ForeColor=Color.FromArgb(153,224,216),AutoSize=true,Margin=new Padding(0,2,0,0) });
        main.Controls.Add(brand);
        main.Controls.Add(new Label { Text=uninstall?"Remove this user's Kestrel installation.":"Your recovery workbench, ready to explore.\nDesktop app · full CLI · AI agent tools",Dock=DockStyle.Fill,Font=new Font("Segoe UI",12) });
        var location=new Panel { Dock=DockStyle.Fill, BackColor=Color.FromArgb(22,30,42), Padding=new Padding(14,9,14,9) };
        location.Controls.Add(new TextBox { Text=InstallerEngine.DefaultRoot,ReadOnly=true,BorderStyle=BorderStyle.None,BackColor=location.BackColor,ForeColor=Color.FromArgb(214,229,238),Dock=DockStyle.Bottom });
        location.Controls.Add(new Label { Text="INSTALL LOCATION · CURRENT USER",AutoSize=true,ForeColor=Color.FromArgb(132,153,172),Dock=DockStyle.Top });main.Controls.Add(location);
        var options=new FlowLayoutPanel { Dock=DockStyle.Fill, FlowDirection=FlowDirection.TopDown, Padding=new Padding(0,9,0,0) };
        options.Controls.Add(desktop);options.Controls.Add(path);main.Controls.Add(options);
        main.Controls.Add(new Label { Text="Source: github.com/nexaridev/Kestrel\nVerifies release checksums before installing. No administrator access required.\nInspection works without a separate Python installation. Building edited EXEs requires Python + PyInstaller.",Dock=DockStyle.Fill,ForeColor=Color.FromArgb(140,160,179),Padding=new Padding(0,8,0,0) });
        main.Controls.Add(status);main.Controls.Add(progress);
        var buttons=new FlowLayoutPanel { Dock=DockStyle.Fill,FlowDirection=FlowDirection.RightToLeft,WrapContents=false };
        buttons.Controls.Add(cancel);buttons.Controls.Add(open);buttons.Controls.Add(install);main.Controls.Add(buttons);Controls.Add(main);
        foreach(Button button in new[]{install,open,cancel})
        {
            button.FlatStyle=FlatStyle.Flat;button.FlatAppearance.BorderColor=Color.FromArgb(55,75,94);
            button.BackColor=Color.FromArgb(26,38,51);button.ForeColor=ForeColor;button.Margin=new Padding(8,8,0,0);
        }
        install.BackColor=Color.FromArgb(153,224,216);install.ForeColor=Color.FromArgb(12,38,42);
        install.Click+=async(_,_)=>await RunAsync();open.Click+=(_,_)=>LaunchInstalled();
        cancel.Click+=(_,_)=>{ if(operation!=null)operation.Cancel();else Close(); };
        FormClosing+=(_,e)=>{ if(operation!=null) { operation.Cancel();e.Cancel=true;status.Text="Cancelling the download / verification…"; } };
        if(uninstall) { install.Text="Remove Kestrel";desktop.Enabled=false;path.Enabled=false;status.Text="Modified and unrecognized files will be preserved."; }
        else if(engine.ReadState() is not null) { install.Text="Update / repair";status.Text="Kestrel is installed. Check GitHub for the latest release."; }
        AcceptButton=install;CancelButton=cancel;ActiveControl=install;
    }

    private async Task RunAsync()
    {
        operation=new CancellationTokenSource();install.Enabled=false;desktop.Enabled=false;path.Enabled=false;cancel.Text="Cancel";
        try
        {
            if(uninstall)
            {
                int preserved=await Task.Run(engine.Uninstall);
                status.Text=$"Kestrel removed. {preserved} modified or unknown file(s) preserved.";
            }
            else
            {
                var state=await engine.InstallLatestAsync(new(path.Checked,desktop.Checked),new Progress<InstallProgress>(p=>{progress.Value=Math.Clamp(p.Percent,0,100);status.Text=p.Message;}),operation.Token);
                executable=Path.Combine(engine.Root,state.Package,"Kestrel.exe");open.Visible=true;
                status.Text="Installed. Open a new terminal and run kestrel-cli --help.";
            }
            progress.Value=100;install.Visible=false;
        }
        catch(OperationCanceledException) { status.Text="Installation cancelled. Downloaded staging files have been cleaned up.";install.Enabled=true; }
        catch(Exception error) { status.Text=error.Message;install.Enabled=true;MessageBox.Show(this,error.Message,"Kestrel setup",MessageBoxButtons.OK,MessageBoxIcon.Error); }
        finally { operation.Dispose();operation=null;desktop.Enabled=!uninstall;path.Enabled=!uninstall;cancel.Text="Close"; }
    }
    private void LaunchInstalled()
    {
        if(executable is not null)Process.Start(new ProcessStartInfo(executable) { UseShellExecute=true,WorkingDirectory=Path.GetDirectoryName(executable) });
    }
}
