using System.Drawing.Drawing2D;
using System.ComponentModel;

namespace Kestrel.Setup;

internal static class Shapes
{
    // Stay in GDI+ so partial paints retain the buffer's transform and clip.
    // TextRenderer's HDC path can lose these during pressed-state repaints.
    public static void Text(Graphics graphics,string text,Font font,Rectangle bounds,Color color,bool centered=false)
    {
        using var format=new StringFormat { Alignment=centered?StringAlignment.Center:StringAlignment.Near,LineAlignment=StringAlignment.Center,FormatFlags=StringFormatFlags.NoWrap,Trimming=StringTrimming.EllipsisCharacter };
        using var brush=new SolidBrush(color);
        graphics.DrawString(text,font,brush,bounds,format);
    }
    public static GraphicsPath Rounded(RectangleF bounds, float radius)
    {
        var path=new GraphicsPath();float d=radius*2;
        path.AddArc(bounds.Left,bounds.Top,d,d,180,90);path.AddArc(bounds.Right-d,bounds.Top,d,d,270,90);
        path.AddArc(bounds.Right-d,bounds.Bottom-d,d,d,0,90);path.AddArc(bounds.Left,bounds.Bottom-d,d,d,90,90);path.CloseFigure();return path;
    }
}

internal sealed class InstallerCheckBox : Control
{
    private bool isChecked;
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool Checked
    {
        get=>isChecked;
        set { if(isChecked==value)return;isChecked=value;Invalidate();CheckedChanged?.Invoke(this,EventArgs.Empty);AccessibilityNotifyClients(AccessibleEvents.StateChange,-1); }
    }
    public event EventHandler? CheckedChanged;
    public InstallerCheckBox()
    {
        SetStyle(ControlStyles.UserPaint|ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.SupportsTransparentBackColor,true);
        SetStyle(ControlStyles.Selectable|ControlStyles.ResizeRedraw,true);
        ForeColor=Color.FromArgb(224,233,241);Cursor=Cursors.Hand;TabStop=true;AccessibleRole=AccessibleRole.CheckButton;
        Padding=new Padding(0,3,0,3);
    }
    protected override void OnClick(EventArgs e) { if(Enabled)Checked=!Checked;base.OnClick(e); }
    protected override void OnMouseDown(MouseEventArgs e) { if(e.Button==MouseButtons.Left)Focus();base.OnMouseDown(e); }
    protected override void OnMouseEnter(EventArgs e) { base.OnMouseEnter(e);Invalidate(); }
    protected override void OnMouseLeave(EventArgs e) { base.OnMouseLeave(e);Invalidate(); }
    protected override void OnGotFocus(EventArgs e) { base.OnGotFocus(e);Invalidate(); }
    protected override void OnLostFocus(EventArgs e) { base.OnLostFocus(e);Invalidate(); }
    protected override void OnKeyDown(KeyEventArgs e)
    {
        if(e.KeyCode==Keys.Space&&!e.Alt&&!e.Control) { e.Handled=true;e.SuppressKeyPress=true;OnClick(EventArgs.Empty); }
        base.OnKeyDown(e);
    }
    protected override AccessibleObject CreateAccessibilityInstance()=>new CheckboxAccessibility(this);
    private sealed class CheckboxAccessibility(InstallerCheckBox owner) : ControlAccessibleObject(owner)
    {
        public override AccessibleStates State=>base.State|(owner.Checked?AccessibleStates.Checked:AccessibleStates.None);
        public override string? DefaultAction=>"Toggle";
        public override void DoDefaultAction() { if(owner.Enabled)owner.OnClick(EventArgs.Empty); }
    }
    protected override void OnPaintBackground(PaintEventArgs e)
    {
        using var background=new SolidBrush(BackColor);
        e.Graphics.FillRectangle(background,ClientRectangle);
    }
    protected override void OnPaint(PaintEventArgs e)
    {
        OnPaintBackground(e);
        int size=Math.Max(16,(int)(18*DeviceDpi/96f));
        var box=new Rectangle(1,(Height-size)/2,size,size);
        e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
        using(var fill=new SolidBrush(Checked?Color.FromArgb(126,218,208):Color.FromArgb(22,35,49)))e.Graphics.FillRectangle(fill,box);
        using(var border=new Pen(Color.FromArgb(157,191,207),1.5f))e.Graphics.DrawRectangle(border,box);
        if(Checked)
        {
            using var tick=new Pen(Color.FromArgb(10,37,42),2.2f);
            e.Graphics.DrawLines(tick,[new PointF(box.Left+size*.22f,box.Top+size*.5f),new PointF(box.Left+size*.43f,box.Top+size*.72f),new PointF(box.Left+size*.8f,box.Top+size*.26f)]);
        }
        var text=new Rectangle(size+9,0,Math.Max(0,Width-size-9),Height);
        Shapes.Text(e.Graphics,Text,Font,text,Enabled?ForeColor:Color.FromArgb(166,183,197));
        if(Focused&&ShowFocusCues)ControlPaint.DrawFocusRectangle(e.Graphics,text);
    }
    public override Size GetPreferredSize(Size proposedSize)
    {
        var text=TextRenderer.MeasureText(Text,Font);
        return new Size(text.Width+(int)(30*DeviceDpi/96f),Math.Max(text.Height,(int)(20*DeviceDpi/96f))+8);
    }
}

internal sealed class InstallerCanvas : Panel
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public float Phase { get; set; }
    public InstallerCanvas() { DoubleBuffered=true;SetStyle(ControlStyles.ResizeRedraw,true); }
    protected override void OnPaintBackground(PaintEventArgs e)
    {
        if(Width<2||Height<2)return;
        e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
        using(var background=new LinearGradientBrush(ClientRectangle,Color.FromArgb(10,14,23),Color.FromArgb(15,29,39),110))e.Graphics.FillRectangle(background,ClientRectangle);
        Glow(e.Graphics,Width*(.15f+.08f*MathF.Sin(Phase)),Height*.93f,500,Color.FromArgb(65,36,131,140));
        Glow(e.Graphics,Width*(.91f+.05f*MathF.Cos(Phase*.8f)),Height*.2f,400,Color.FromArgb(35,78,89,177));
        using var outline=Shapes.Rounded(new RectangleF(.5f,.5f,Width-1,Height-1),13);
        using var pen=new Pen(Color.FromArgb(57,77,94));e.Graphics.DrawPath(pen,outline);
    }
    private static void Glow(Graphics g,float x,float y,float diameter,Color color)
    {
        using var shape=new GraphicsPath();shape.AddEllipse(x-diameter/2,y-diameter/2,diameter,diameter);
        using var brush=new PathGradientBrush(shape) { CenterColor=color,SurroundColors=[Color.FromArgb(0,color)] };
        g.FillPath(brush,shape);
    }
}

internal sealed class InstallerButton : Button
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public bool Accent { get; set; }
    private bool hover;
    public InstallerButton()
    {
        SetStyle(ControlStyles.UserPaint|ControlStyles.AllPaintingInWmPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.SupportsTransparentBackColor,true);
        BackColor=Color.FromArgb(11,16,24);FlatStyle=FlatStyle.Flat;FlatAppearance.BorderSize=0;Cursor=Cursors.Hand;
    }
    protected override void OnMouseEnter(EventArgs e) { hover=true;Invalidate();base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { hover=false;Invalidate();base.OnMouseLeave(e); }
    protected override void OnPaint(PaintEventArgs e)
    {
        if(Width<2||Height<2)return;
        using(var background=new SolidBrush(BackColor))e.Graphics.FillRectangle(background,ClientRectangle);
        e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
        using var shape=Shapes.Rounded(new RectangleF(1,1,Width-2,Height-2),9);
        Color left=Accent?Color.FromArgb(153,225,216):Color.FromArgb(24,35,48);
        Color right=Accent?Color.FromArgb(133,186,222):Color.FromArgb(29,41,57);
        if(!Enabled) { left=Color.FromArgb(45,65,74);right=Color.FromArgb(44,57,73); }
        else if(hover) { left=ControlPaint.Light(left,.12f);right=ControlPaint.Light(right,.12f); }
        using(var brush=new LinearGradientBrush(ClientRectangle,left,right,20))e.Graphics.FillPath(brush,shape);
        using(var pen=new Pen(Accent?Color.FromArgb(130,202,210):Color.FromArgb(53,72,91)))e.Graphics.DrawPath(pen,shape);
        Shapes.Text(e.Graphics,Text,Font,ClientRectangle,Enabled?(Accent?Color.FromArgb(12,35,43):Color.FromArgb(220,232,241)):Color.FromArgb(145,163,173),true);
        if(Focused) { using var focus=new Pen(Color.FromArgb(100,240,250,255)) { DashStyle=DashStyle.Dot };e.Graphics.DrawRectangle(focus,7,7,Width-15,Height-15); }
    }
}

internal sealed class InstallerProgress : Control
{
    [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
    public int Value { get; set; }
    private float displayed;
    public InstallerProgress() { DoubleBuffered=true;SetStyle(ControlStyles.SupportsTransparentBackColor,true);BackColor=Color.Transparent; }
    public void Advance() { displayed+=(Value-displayed)*.18f;if(Math.Abs(Value-displayed)<.1f)displayed=Value;if(displayed!=0||Value!=0)Invalidate(); }
    protected override void OnPaint(PaintEventArgs e)
    {
        if(Width<2||Height<2)return;
        e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
        using var track=Shapes.Rounded(new RectangleF(0,0,Width,Height),Height/2f);
        using(var brush=new SolidBrush(Color.FromArgb(33,49,63)))e.Graphics.FillPath(brush,track);
        var saved=e.Graphics.Save();
        e.Graphics.SetClip(track,System.Drawing.Drawing2D.CombineMode.Intersect);
        using var fill=new LinearGradientBrush(ClientRectangle,Color.FromArgb(115,218,204),Color.FromArgb(124,162,234),0f);
        e.Graphics.FillRectangle(fill,0,0,Width*displayed/100,Height);
        e.Graphics.Restore(saved);
    }
}
