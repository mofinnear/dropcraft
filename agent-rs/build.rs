fn main() {
    #[cfg(target_os = "windows")]
    {
        println!("cargo:rerun-if-changed=../assets/DropCraft.ico");
        let mut res = winres::WindowsResource::new();
        res.set("ProductName", "DropCraft");
        res.set(
            "FileDescription",
            "DropCraft — Single-Directory WebDAV, Workbench & Message Board",
        );
        res.set_icon("../assets/DropCraft.ico");
        res.set_manifest(
            r#"<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>"#,
        );
        let _ = res.compile();
    }
}
