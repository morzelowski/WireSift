namespace WireSiftDesktop;

internal static class ProjectDialogs
{
    internal static OpenFileDialog OpenPicker(string title) => new()
    {
        Title = title,
        Filter = "WireSift (*.wiresift;*.wiresiftx)|*.wiresift;*.wiresiftx",
        CheckFileExists = true,
        CheckPathExists = true,
        Multiselect = false,
        RestoreDirectory = true,
    };

    internal static string? PromptPassphrase(IWin32Window owner, string title, string label, string unlockText, string cancelText)
    {
        using var dialog = new Form
        {
            Text = title,
            StartPosition = FormStartPosition.CenterParent,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            ShowInTaskbar = false,
            AutoScaleMode = AutoScaleMode.Font,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(12),
        };
        using var layout = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 1 };
        using var input = new TextBox
        {
            UseSystemPasswordChar = true,
            MaxLength = 1025,
            Width = 320,
            AccessibleName = label,
            Dock = DockStyle.Top,
        };
        using var actions = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Dock = DockStyle.Fill };
        using var unlock = new Button { Text = unlockText, DialogResult = DialogResult.OK, AutoSize = true };
        using var cancel = new Button { Text = cancelText, DialogResult = DialogResult.Cancel, AutoSize = true };
        layout.Controls.Add(new Label { Text = label, AutoSize = true });
        layout.Controls.Add(input);
        actions.Controls.Add(unlock);
        actions.Controls.Add(cancel);
        layout.Controls.Add(actions);
        dialog.Controls.Add(layout);
        dialog.AcceptButton = unlock;
        dialog.CancelButton = cancel;
        dialog.ActiveControl = input;
        var accepted = dialog.ShowDialog(owner) == DialogResult.OK;
        var passphrase = accepted ? input.Text : null;
        input.Clear();
        return passphrase;
    }
}
