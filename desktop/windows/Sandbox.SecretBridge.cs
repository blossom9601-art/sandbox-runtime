using System;
using System.Security.Cryptography;
using System.Text;

[assembly: System.Reflection.AssemblyTitle("Sandbox Secret Bridge")]
[assembly: System.Reflection.AssemblyCompany("Stackliner")]
[assembly: System.Reflection.AssemblyProduct("Sandbox Runtime")]
[assembly: System.Reflection.AssemblyVersion("1.22.4.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.22.4.0")]

namespace Sandbox.SecretBridge
{
    internal static class Program
    {
        private static readonly byte[] Entropy = Encoding.UTF8.GetBytes(
            "Stackliner.Sandbox.Secrets.Vault.v1");

        private static int Main(string[] args)
        {
            if (args.Length != 1 ||
                (args[0] != "protect" && args[0] != "unprotect"))
            {
                Console.Error.WriteLine(
                    "Usage: Sandbox.SecretBridge.exe protect|unprotect");
                return 2;
            }

            try
            {
                string input = Console.In.ReadToEnd();
                if (args[0] == "protect")
                {
                    byte[] plaintext = Encoding.UTF8.GetBytes(input);
                    byte[] ciphertext = ProtectedData.Protect(
                        plaintext,
                        Entropy,
                        DataProtectionScope.CurrentUser);
                    Console.Out.Write(Convert.ToBase64String(ciphertext));
                    Array.Clear(plaintext, 0, plaintext.Length);
                    return 0;
                }

                byte[] protectedBytes = Convert.FromBase64String(input.Trim());
                byte[] clearBytes = ProtectedData.Unprotect(
                    protectedBytes,
                    Entropy,
                    DataProtectionScope.CurrentUser);
                Console.Out.Write(Encoding.UTF8.GetString(clearBytes));
                Array.Clear(clearBytes, 0, clearBytes.Length);
                return 0;
            }
            catch
            {
                Console.Error.WriteLine(
                    "Sandbox Secret Bridge could not process the protected value.");
                return 1;
            }
        }
    }
}
