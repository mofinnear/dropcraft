fn main() {
    #[cfg(target_os = "windows")]
    {
        let mut res = winres::WindowsResource::new();
        res.set("ProductName", "DropCraft Agent");
        res.set("FileDescription", "DropCraft Single-Directory WebDAV & File Share Agent");
        let _ = res.compile();
    }
}
