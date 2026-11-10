using Microsoft.Win32;
using System.Text.Json;
using System.Security.Cryptography;
using System.Management;

static class UsbControl
{
    const string Key=@"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
    public static string Apply(JsonElement[] policies,string root)
    {
        if(Environment.GetEnvironmentVariable("DLP_USB_ENFORCEMENT_ENABLED")!="true")return File.Exists(Path.Combine(root,"usb-policy-original.bin"))?"restore_required":"unsupported";
        bool deny=policies.Any(p=>p.GetProperty("channel").GetString()=="usb" && p.GetProperty("mode").GetString()=="block" && p.TryGetProperty("usb_action",out var action) && action.GetString()=="deny_write");
        string backup=Path.Combine(root,"usb-policy-original.bin");
        using var key=Registry.LocalMachine.CreateSubKey(Key,true) ?? throw new UnauthorizedAccessException("USB policy registry unavailable");
        object? current=key.GetValue("Deny_Write");
        if(current!=null && (current is not int number || number is not (0 or 1)))return "conflict";
        if(deny)
        {
            if(!File.Exists(backup))
            {
                object? previous=key.GetValue("Deny_Write");
                var snapshot=JsonSerializer.SerializeToUtf8Bytes(new {existed=previous!=null,value=previous is int n?n:0});
                File.WriteAllBytes(backup,ProtectedData.Protect(snapshot,null,DataProtectionScope.LocalMachine));
            }
            key.SetValue("Deny_Write",1,RegistryValueKind.DWord);
            key.Flush();
            return Convert.ToInt32(key.GetValue("Deny_Write",0))==1?"configured_pending_test":"failed";
        }
        if(File.Exists(backup))
        {
            using var old=JsonDocument.Parse(ProtectedData.Unprotect(File.ReadAllBytes(backup),null,DataProtectionScope.LocalMachine));
            // Never overwrite an unexpected value written by a different administrator/management plane.
            if(Convert.ToInt32(key.GetValue("Deny_Write",0))!=1)return "conflict";
            if(old.RootElement.GetProperty("existed").GetBoolean())key.SetValue("Deny_Write",old.RootElement.GetProperty("value").GetInt32(),RegistryValueKind.DWord);
            else key.DeleteValue("Deny_Write",false);
            key.Flush();File.Delete(backup);
        }
        return "audit";
    }
    public static Dictionary<string,object> Inventory(string driveName)
    {
        var result=new Dictionary<string,object>{{"path",driveName},{"device_type","removable_storage"},{"transport","unknown"},{"trust_status","unknown"},{"enforcement_status","audit"}};
        try
        {
            using var search=new ManagementObjectSearcher("SELECT DeviceID,SerialNumber,Model,InterfaceType,PNPDeviceID FROM Win32_DiskDrive");
            using var disks=search.Get();
            foreach(ManagementObject disk in disks)
            using(disk)
            using(var partitions=disk.GetRelated("Win32_DiskPartition"))
            foreach(ManagementObject partition in partitions)
            using(partition)
            using(var logical=partition.GetRelated("Win32_LogicalDisk"))
            foreach(ManagementObject volume in logical)
            using(volume)
            {
                if(!string.Equals(volume["DeviceID"]?.ToString()?.TrimEnd('\\'),driveName.TrimEnd('\\'),StringComparison.OrdinalIgnoreCase))continue;
                result["model"]=disk["Model"]?.ToString()?.Trim()??"";
                result["serial"]=disk["SerialNumber"]?.ToString()?.Trim()??"";
                result["pnp_device_id"]=disk["PNPDeviceID"]?.ToString()??"";
                result["transport"]=string.Equals(disk["InterfaceType"]?.ToString(),"USB",StringComparison.OrdinalIgnoreCase)?"usb":"unverified";
                return result;
            }
        }
        catch(Exception ex) when(ex is ManagementException or UnauthorizedAccessException){}
        return result;
    }
}
