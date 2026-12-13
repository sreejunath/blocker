using System.Windows;
using System.Windows.Input;

namespace CrosopideBlocker.GUI;

public partial class PasswordConfirmDialog : Window
{
    public string EnteredPassword { get; private set; } = string.Empty;

    public PasswordConfirmDialog()
    {
        InitializeComponent();
        Loaded += (_, _) => ConfirmPasswordBox.Focus();
    }

    private void Confirm_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(ConfirmPasswordBox.Password))
        {
            ErrorText.Text = "Please enter the administrator password.";
            ErrorText.Visibility = Visibility.Visible;
            return;
        }

        EnteredPassword = ConfirmPasswordBox.Password;
        DialogResult = true;
        Close();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
        Close();
    }

    private void ConfirmPasswordBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
            Confirm_Click(sender, e);
    }
}
