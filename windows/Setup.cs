using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

class Setup {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateDirectoryW(string path, IntPtr securityAttributes);
    const string Name = "OGKAgent";
    const string Run = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    static readonly string Home = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "OGK Family");
    static readonly string Data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "OGK");
    static readonly string Agent = Path.Combine(Home, "OGK-Agent.exe");
    static readonly string Marker = Path.Combine(Home, "family-installed");
    static readonly string Cert = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "OGK.crt");

    static int Execute(string file, string args) {
        using (var p = Process.Start(new ProcessStartInfo(file, args) {
            UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Home
        })) {
            p.WaitForExit();
            return p.ExitCode;
        }
    }

    static void Sc(string args) {
        if (Execute(Path.Combine(Environment.SystemDirectory, "sc.exe"), args) != 0)
            throw new Exception("Windows không thực hiện được thao tác dịch vụ: " + args.Split(' ')[0]);
    }

    static void Startup(bool enable) {
        using (var key = Registry.LocalMachine.OpenSubKey(Run, true)) {
            if (enable) key.SetValue("OGK Family", "\"" + Agent + "\" --tray");
            else key.DeleteValue("OGK Family", false);
        }
    }

    static void RemoveService() {
        using (var service = new ServiceController(Name)) {
            if (service.Status != ServiceControllerStatus.Stopped) {
                if (service.Status != ServiceControllerStatus.StopPending) service.Stop();
                service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(45));
            }
        }
        Sc("delete " + Name);
    }

    static void CheckDirectory(string path) {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new Exception("Đường dẫn cài đặt không hợp lệ: " + path);
    }

    static void Uninstall() {
        CheckDirectory(Home);
        CheckDirectory(Data);
        if (MessageBox.Show("Gỡ OGK và xóa dữ liệu trên máy con? Dữ liệu máy phụ huynh vẫn được giữ.",
            "OGK", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        foreach (var p in Process.GetProcessesByName("OGK-Agent")) {
            if (p.SessionId != 0) throw new Exception("Hãy đăng xuất tài khoản trẻ em rồi mở lại bộ cài bằng tài khoản quản trị.");
        }
        Startup(false);
        if (Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Name) != null)
            RemoveService();
        if (Execute(Agent, "--restore-dns") != 0)
            throw new Exception("Chưa khôi phục được DNS. Vui lòng thử gỡ lại OGK.");
        Directory.Delete(Data, true);
        Directory.Delete(Home, true);
        MessageBox.Show("Đã gỡ OGK. Hãy thu hồi thiết bị trên bảng phụ huynh.", "OGK");
    }

    static void Install() {
        if (Directory.Exists(Home) || Directory.Exists(Data) ||
            Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + Name) != null)
            throw new Exception("Đã có dịch vụ hoặc dữ liệu OGK. Bộ cài sẽ không ghi đè.");
        if (!File.Exists(Cert) || new FileInfo(Cert).Length > 16384)
            throw new Exception("Hãy giải nén toàn bộ OGK-Con.zip từ máy phụ huynh. Cần có OGK.crt bên cạnh OGK-Setup.exe.");
        bool service = false, complete = false, created = false;
        if (!CreateDirectoryW(Home, IntPtr.Zero)) throw new IOException("Không thể tạo thư mục OGK.");
        try {
            using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload"))
            using (var zip = new ZipArchive(stream, ZipArchiveMode.Read)) zip.ExtractToDirectory(Home);
            var acl = new DirectorySecurity();
            acl.SetAccessRuleProtection(true, false);
            foreach (var sid in new [] { "S-1-5-18", "S-1-5-32-544" })
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),
                    FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            if (!CreateDirectoryW(Data, IntPtr.Zero)) throw new IOException("Không thể tạo thư mục dữ liệu OGK.");
            CheckDirectory(Data);
            Directory.SetAccessControl(Data, acl);
            created = true;
            File.WriteAllBytes(Path.Combine(Data, "OGK.crt"), File.ReadAllBytes(Cert));
            int result = Execute(Agent, "--pair");
            if (result == 2) return;
            if (result != 0) throw new Exception("Không thể hoàn tất ghép đôi.");
            Sc("create " + Name + " binPath= \"\\\"" + Agent + "\\\" --service\" start= auto DisplayName= \"OGK Family\"");
            service = true;
            // Recover after crashes only. An intentional Tray safety stop must stay stopped.
            Sc("failure " + Name + " reset= 86400 actions= restart/5000/restart/5000/restart/10000");
            Sc("description " + Name + " \"OGK Family - child screen time and application limits\"");
            using (var control = new ServiceController(Name)) {
                control.Start();
                control.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(45));
                for (int i = 0; i < 90 && !File.Exists(Path.Combine(Data, "ipc.token")); i++) Thread.Sleep(500);
                control.Refresh();
                if (control.Status != ServiceControllerStatus.Running || !File.Exists(Path.Combine(Data, "ipc.token")))
                    throw new Exception("Dịch vụ OGK chưa sẵn sàng. Hãy kiểm tra kết nối và tạo mã mới.");
            }
            Startup(true);
            File.WriteAllText(Marker, "OGK Family");
            complete = true;
            MessageBox.Show("Đã ghép đôi. Đăng xuất rồi đăng nhập tài khoản Windows tiêu chuẩn của con để mở OGK. Để gỡ, đăng xuất tài khoản con rồi chạy lại bộ cài.", "OGK");
        } finally {
            if (!complete) {
                if (service) { Startup(false); RemoveService(); }
                if (created) Directory.Delete(Data, true);
                Directory.Delete(Home, true);
            }
        }
    }

    [STAThread]
    static int Main() {
        try {
            using (var mutex = new Mutex(false, @"Global\OGKFamilySetup")) {
                if (!mutex.WaitOne(0)) return 1;
                if (File.Exists(Marker)) Uninstall();
                else Install();
            }
            return 0;
        } catch (Exception e) {
            MessageBox.Show(e.Message, "OGK", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
