#![cfg(target_os = "windows")]

use std::{
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop, EventLoopBuilder, EventLoopProxy},
    platform::windows::{IconExtWindows, WindowBuilderExtWindows},
    window::{Icon as TaoIcon, Theme as TaoTheme, Window, WindowBuilder},
};
use tray_icon::{
    menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem},
    Icon as TrayIconImage, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent,
};
use wry::{Theme as WryTheme, WebContext, WebView, WebViewBuilder, WebViewBuilderExtWindows};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone)]
pub enum GuiEvent {
    ShowWindow,
    Tray(TrayIconEvent),
    Menu(MenuEvent),
}

pub fn create_event_loop() -> (EventLoop<GuiEvent>, EventLoopProxy<GuiEvent>) {
    let event_loop = EventLoopBuilder::<GuiEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    (event_loop, proxy)
}

fn webview_data_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .or_else(|| std::env::var_os("APPDATA"))
        .or_else(|| std::env::var_os("TEMP"))
        .map(|base| PathBuf::from(base).join("DropCraft").join("WebView2"))
}

fn load_window_icon() -> Option<TaoIcon> {
    TaoIcon::from_resource(1, None)
        .or_else(|_| TaoIcon::from_resource(32512, None))
        .ok()
}

fn load_tray_icon() -> Option<TrayIconImage> {
    if let Ok(icon) = TrayIconImage::from_resource(1, None) {
        return Some(icon);
    }
    if let Ok(icon) = TrayIconImage::from_resource(32512, None) {
        return Some(icon);
    }
    // 16x16 cyan dot fallback so tray icon creation never panics.
    let size = 16usize;
    let mut rgba = Vec::with_capacity(size * size * 4);
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - 7.5;
            let dy = y as f32 - 7.5;
            if dx * dx + dy * dy <= 49.0 {
                rgba.extend_from_slice(&[34, 199, 216, 255]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    TrayIconImage::from_rgba(rgba, size as u32, size as u32).ok()
}

fn launch_edge_app(url: &str) {
    let app_arg = format!("--app={url}");
    let mut candidates: Vec<PathBuf> = Vec::new();
    for env_key in ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"] {
        if let Ok(base) = std::env::var(env_key) {
            candidates.push(
                PathBuf::from(base)
                    .join("Microsoft")
                    .join("Edge")
                    .join("Application")
                    .join("msedge.exe"),
            );
        }
    }

    for path in candidates {
        if path.is_file() {
            if Command::new(&path)
                .arg(&app_arg)
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .is_ok()
            {
                return;
            }
        }
    }

    if Command::new("msedge")
        .arg(&app_arg)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .is_ok()
    {
        return;
    }

    let _ = Command::new("cmd")
        .args(["/C", "start", "", url])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
}

fn show_or_launch(
    window_and_webview: &Option<(Window, WebView)>,
    url: &str,
    last_edge_launch: &mut Option<Instant>,
) {
    if let Some((window, _)) = window_and_webview {
        window.set_visible(true);
        if window.is_minimized() {
            window.set_minimized(false);
        }
        window.set_focus();
    } else {
        let now = Instant::now();
        let should_launch = last_edge_launch
            .map(|prev| now.duration_since(prev) >= Duration::from_millis(1500))
            .unwrap_or(true);
        if should_launch {
            *last_edge_launch = Some(now);
            launch_edge_app(url);
        }
    }
}

pub fn run_event_loop(
    event_loop: EventLoop<GuiEvent>,
    proxy: EventLoopProxy<GuiEvent>,
    url: String,
    start_hidden: bool,
) -> ! {
    let proxy_tray = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = proxy_tray.send_event(GuiEvent::Tray(event));
    }));

    let proxy_menu = proxy;
    MenuEvent::set_event_handler(Some(Arc::new(move |event| {
        let _ = proxy_menu.send_event(GuiEvent::Menu(event));
    })));

    let tray_menu = Menu::new();
    let show_item = MenuItem::new("显示 DropCraft 窗口", true, None);
    let quit_item = MenuItem::new("退出 DropCraft", true, None);
    let show_id: MenuId = show_item.id().clone();
    let quit_id: MenuId = quit_item.id().clone();
    let _ = tray_menu.append(&show_item);
    let _ = tray_menu.append(&PredefinedMenuItem::separator());
    let _ = tray_menu.append(&quit_item);

    let mut tray_builder = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip(format!(
            "DropCraft v{} — 共享文件夹与实时留言板",
            env!("CARGO_PKG_VERSION")
        ))
        .with_menu_on_left_click(false)
        .with_menu_on_right_click(true);
    if let Some(icon) = load_tray_icon() {
        tray_builder = tray_builder.with_icon(icon);
    }
    let tray_result = tray_builder.build();
    let tray_failed = tray_result.is_err();
    if let Err(ref err) = tray_result {
        eprintln!("[DropCraft WARN] 创建系统托盘图标失败，将强制显示主窗口: {err}");
    }
    let mut tray_icon = tray_result.ok();

    let win_icon = load_window_icon();
    let mut web_context = WebContext::new(webview_data_dir());
    let win_builder = WindowBuilder::new()
        .with_title("DropCraft")
        .with_inner_size(LogicalSize::new(920.0, 680.0))
        .with_visible(false)
        .with_theme(Some(TaoTheme::Dark))
        .with_background_color((14, 16, 20, 255))
        .with_window_icon(win_icon.clone())
        .with_taskbar_icon(win_icon);

    let window_and_webview: Option<(Window, WebView)> = match win_builder.build(&event_loop) {
        Ok(window) => {
            let wv_res = WebViewBuilder::new_with_web_context(&mut web_context)
                .with_url(&url)
                .with_theme(WryTheme::Dark)
                .with_background_color((14, 16, 20, 255))
                .build(&window);
            match wv_res {
                Ok(webview) => Some((window, webview)),
                Err(err) => {
                    eprintln!("[DropCraft WARN] WebView2 初始化失败（{err}），降级为 Edge 独立应用窗口模式");
                    drop(window);
                    None
                }
            }
        }
        Err(err) => {
            eprintln!("[DropCraft WARN] 原生窗口创建失败（{err}），降级为 Edge 独立应用窗口模式");
            None
        }
    };

    let mut last_edge_launch: Option<Instant> = None;

    if !start_hidden || tray_failed {
        show_or_launch(&window_and_webview, &url, &mut last_edge_launch);
    }

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let _keep_context = &web_context;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                if let Some((window, _)) = &window_and_webview {
                    window.set_visible(false);
                }
            }
            Event::UserEvent(GuiEvent::ShowWindow) => {
                show_or_launch(&window_and_webview, &url, &mut last_edge_launch);
            }
            Event::UserEvent(GuiEvent::Tray(tray_ev)) => match tray_ev {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => {
                    show_or_launch(&window_and_webview, &url, &mut last_edge_launch);
                }
                _ => {}
            },
            Event::UserEvent(GuiEvent::Menu(menu_ev)) => {
                if menu_ev.id == show_id {
                    show_or_launch(&window_and_webview, &url, &mut last_edge_launch);
                } else if menu_ev.id == quit_id {
                    tray_icon.take();
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::LoopDestroyed => {
                tray_icon.take();
            }
            _ => {}
        }
    });
}
