using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Net.NetworkInformation;
using Microsoft.Win32;
using System.Threading;

class Observation : ServiceBase {
    static string root=AppDomain.CurrentDomain.BaseDirectory;
    static void Log(string msg) { File.AppendAllText(Path.Combine(root,"boot.txt"),DateTime.UtcNow.ToString("o")+" "+msg+Environment.NewLine); }
    static int Mode() { return Convert.ToInt32(Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot\Option","OptionValue",0)); }
    static void Record() {
        Log(Environment.MachineName+" SafeBoot OptionValue="+Mode()+" SAFEBOOT_OPTION="+Environment.GetEnvironmentVariable("SAFEBOOT_OPTION"));
        using(var s=new ServiceController("OGKAgent")) Log("OGKAgent="+s.Status);
        foreach(var a in IPGlobalProperties.GetIPGlobalProperties().GetActiveUdpListeners()) if(a.Port==53)Log("UDP53 "+a);
        int count=0;
        foreach(var a in IPGlobalProperties.GetIPGlobalProperties().GetActiveUdpListeners()) if(a.Port==53)count++;
        Log("UDP53 count="+count);
        foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()) if(nic.NetworkInterfaceType==NetworkInterfaceType.Ethernet) {
            Log(nic.Name+" "+nic.OperationalStatus);
            foreach(var d in nic.GetIPProperties().DnsAddresses)Log("DNS "+d);
        }
    }
    protected override void OnStart(string[] args) {
        new Thread(delegate(){
            try{
                if(Mode()!=2 || !File.Exists(root+"armed"))return;
                File.Move(root+"armed",root+"consumed");
                try {
                    for(int i=0;i<3;i++){
                        Thread.Sleep(15000);
                        try{Record();}catch(Exception e){Log(e.Message);}
                    }
                } finally {
                    Log("Returning to default boot");
                    Process.Start(Path.Combine(Environment.SystemDirectory,"shutdown.exe"),"/r /t 0 /d p:0:0");
                }
            } catch(Exception e){Log(e.ToString());}
        }).Start();
    }
    static void Main(string[] args) {
        if(args.Length==1 && args[0]=="sample"){Record();return;}
        ServiceBase.Run(new Observation{ServiceName="OGKLabBoot80d"});
    }
}
