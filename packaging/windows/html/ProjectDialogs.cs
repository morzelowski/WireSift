namespace WireSiftDesktop;

internal static class ProjectDialogs
{
    internal static bool ConfirmTemporaryDiscard(IWin32Window owner, DialogCopy copy)
    {
        var discard = new TaskDialogButton(copy.DiscardTemporary);
        var cancel = new TaskDialogButton(copy.Cancel);
        var page = new TaskDialogPage
        {
            Caption = "WireSift",
            Heading = copy.DiscardTemporaryMessage,
            Icon = TaskDialogIcon.Warning,
            AllowCancel = true,
            DefaultButton = cancel,
            Buttons = { discard, cancel },
        };
        return TaskDialog.ShowDialog(owner, page, TaskDialogStartupLocation.CenterOwner) == discard;
    }

    internal static OpenFileDialog OpenPicker(string title) => new()
    {
        Title = title,
        Filter = "WireSift (*.wiresift;*.wiresiftx)|*.wiresift;*.wiresiftx",
        CheckFileExists = true,
        CheckPathExists = true,
        Multiselect = false,
        RestoreDirectory = true,
    };

    internal static SaveFileDialog SaveProjectPicker(string title, bool encrypted = false) => new()
    {
        Title = title,
        Filter = encrypted ? "WireSift (*.wiresiftx)|*.wiresiftx" : "WireSift (*.wiresift)|*.wiresift",
        DefaultExt = encrypted ? "wiresiftx" : "wiresift",
        AddExtension = true,
        FileName = encrypted ? "WireSift-copy.wiresiftx" : "WireSift.wiresift",
        CheckPathExists = true,
        OverwritePrompt = false,
        RestoreDirectory = true,
    };

    internal static string? PromptPassphrase(
        IWin32Window owner,
        string title,
        string label,
        string unlockText,
        string cancelText,
        string? confirmationLabel = null,
        string? mismatchText = null)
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
        using var input = PasswordInput(label);
        using var confirmation = confirmationLabel is null ? null : PasswordInput(confirmationLabel);
        using var warning = new Label
        {
            Text = mismatchText,
            AutoSize = true,
            MaximumSize = new Size(320, 0),
            Visible = false,
        };
        using var actions = new FlowLayoutPanel { FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Dock = DockStyle.Fill };
        using var unlock = new Button { Text = unlockText, DialogResult = DialogResult.OK, AutoSize = true };
        using var cancel = new Button { Text = cancelText, DialogResult = DialogResult.Cancel, AutoSize = true };
        layout.Controls.Add(new Label { Text = label, AutoSize = true });
        layout.Controls.Add(input);
        if (confirmation is not null)
        {
            layout.Controls.Add(new Label { Text = confirmationLabel, AutoSize = true });
            layout.Controls.Add(confirmation);
            layout.Controls.Add(warning);
            unlock.Enabled = false;
            input.TextChanged += UpdateConfirmation;
            confirmation.TextChanged += UpdateConfirmation;
        }
        actions.Controls.Add(unlock);
        actions.Controls.Add(cancel);
        layout.Controls.Add(actions);
        dialog.Controls.Add(layout);
        dialog.AcceptButton = unlock;
        dialog.CancelButton = cancel;
        dialog.ActiveControl = input;
        try
        {
            return dialog.ShowDialog(owner) == DialogResult.OK && unlock.Enabled ? input.Text : null;
        }
        finally
        {
            input.Clear();
            confirmation?.Clear();
        }

        void UpdateConfirmation(object? sender, EventArgs args)
        {
            var matches = string.Equals(input.Text, confirmation?.Text, StringComparison.Ordinal);
            unlock.Enabled = matches && ProjectBridge.ValidPassphrase(input.Text);
            warning.Visible = (confirmation?.TextLength ?? 0) > 0 && !matches;
        }
    }

    private static TextBox PasswordInput(string label) => new()
    {
        UseSystemPasswordChar = true,
        MaxLength = 1025,
        Width = 320,
        AccessibleName = label,
        Dock = DockStyle.Top,
    };
}
