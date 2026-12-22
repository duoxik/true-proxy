#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod app;

slint::include_modules!();

fn main() {
    #[cfg(windows)]
    true_proxy::platform::windows::harden_dll_search_order();
    // Retain upstream notices in the standalone EXE without adding a UI screen.
    std::hint::black_box(include_str!("../docs/licenses/lucide.txt"));
    // Integration-only parent: never shipped and never opens UI, UAC or WinDivert.
    #[cfg(all(windows, debug_assertions))]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--exercise-update")
    {
        let result = (|| -> anyhow::Result<()> {
            let directory = std::path::PathBuf::from(
                std::env::args_os()
                    .nth(2)
                    .ok_or_else(|| anyhow::anyhow!("Missing fixture directory"))?,
            );
            let payload = directory.join("payload.exe");
            let staged = true_proxy::updates::Staged {
                directory,
                release: true_proxy::updates::Release {
                    version: "999.0.0".into(),
                    notes: String::new(),
                    changelog: Vec::new(),
                    asset_id: 1,
                    size: std::fs::metadata(&payload)?.len(),
                    sha256: true_proxy::platform::windows::update::sha256(&payload)?,
                },
            };
            true_proxy::updates::installer::prepare(&staged)
        })();
        if let Err(error) = &result
            && let Some(root) = std::env::args_os().nth(2)
        {
            let _ = std::fs::write(
                std::path::PathBuf::from(root).join("parent-error.txt"),
                format!("{error:#}"),
            );
        }
        std::process::exit(if result.is_ok() { 0 } else { 1 });
    }
    #[cfg(windows)]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--apply-update")
    {
        let arguments = std::env::args().skip(2).collect::<Vec<_>>();
        if arguments.len() != 3 {
            std::process::exit(2);
        }
        let result = (|| -> anyhow::Result<()> {
            true_proxy::updates::installer::apply(
                arguments[0].parse()?,
                arguments[1].parse()?,
                &arguments[2],
            )
        })();
        if let Err(error) = &result {
            let parent_running = arguments[0]
                .parse()
                .ok()
                .zip(arguments[1].parse().ok())
                .and_then(|(pid, created)| {
                    true_proxy::platform::windows::update::Parent::open(pid, created).ok()
                })
                .is_some_and(|parent| parent.is_running());
            if !parent_running {
                true_proxy::platform::show_error(&format!(
                    "Could not install the update: {error:#}"
                ));
            }
        }
        std::process::exit(if result.is_ok() { 0 } else { 1 });
    }
    #[cfg(windows)]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--check-updates" || arg == "--download-update")
    {
        let arguments = std::env::args_os().collect::<Vec<_>>();
        let Some(report) = arguments.get(2) else {
            std::process::exit(2);
        };
        let result = (|| -> anyhow::Result<serde_json::Value> {
            let current = arguments
                .get(3)
                .and_then(|arg| arg.to_str())
                .unwrap_or(true_proxy::updates::VERSION);
            let release = true_proxy::updates::latest_since(current)?;
            let available = release
                .as_ref()
                .map(|release| true_proxy::updates::is_newer(release, current))
                .transpose()?
                .unwrap_or(false);
            if arguments[1] == "--download-update" {
                let root = std::path::Path::new(report)
                    .parent()
                    .ok_or_else(|| anyhow::anyhow!("Missing output directory"))?;
                let release = release
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("No published executable"))?;
                let staged =
                    true_proxy::updates::download(release, &root.join("download"), |_, _| {})?;
                return Ok(
                    serde_json::json!({"ok":true,"download":staged.payload(),"release":release,"interception":false,"installation":false}),
                );
            }
            Ok(
                serde_json::json!({"ok":true,"current_version":current,"available":available,"release":release,"interception":false,"installation":false}),
            )
        })();
        let data = match &result {
            Ok(data) => data.clone(),
            Err(error) => {
                serde_json::json!({"ok":false,"error":format!("{error:#}"),"interception":false,"installation":false})
            }
        };
        let written = std::fs::write(report, data.to_string());
        std::process::exit(if result.is_ok() && written.is_ok() {
            0
        } else {
            1
        });
    }
    // Safe packaging diagnostic: no UI, config, elevation, or WinDivertOpen.
    #[cfg(windows)]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|arg| arg == "--check-driver")
    {
        let Some(report) = std::env::args_os().nth(2) else {
            std::process::exit(2);
        };
        let result = (|| -> anyhow::Result<std::path::PathBuf> {
            let driver = true_proxy::platform::windows::divert::Driver::load()?;
            driver.validate_filter("!impostor and !loopback and ((outbound and (tcp or udp)) or (inbound and (tcp.SrcPort == 53 or udp.SrcPort == 53)))", 0)?;
            driver.validate_filter("event == CLOSE and (protocol == 6 or protocol == 17)", 3)?;
            Ok(driver.library_path().to_owned())
        })();
        let report_data = match &result {
            Ok(path) => serde_json::json!({"ok": true, "dll": path, "interception": false}),
            Err(error) => {
                serde_json::json!({"ok": false, "error": format!("{error:#}"), "interception": false})
            }
        };
        let written = std::fs::write(report, report_data.to_string());
        std::process::exit(if result.is_ok() && written.is_ok() {
            0
        } else {
            1
        });
    }
    if let Err(error) = app::run() {
        // When launched by the update helper with --update-health, exit immediately
        // instead of blocking behind a modal dialog for 30s so rollback happens at once.
        let update_health = std::env::args_os().any(|arg| arg == "--update-health");
        if update_health {
            std::process::exit(1);
        }
        true_proxy::platform::show_error(&format!("{error:#}"));
        std::process::exit(1);
    }
}

#[cfg(all(test, debug_assertions))]
mod ui_tests {
    use super::*;
    use i_slint_backend_testing::{AccessibleRole, ElementHandle};
    use slint::{ComponentHandle, Model, platform::PointerEventButton};
    use std::{cell::Cell, rc::Rc};

    fn click(ui: &MainWindow, label: &str) {
        let element = ElementHandle::find_by_accessible_label(ui, label)
            .find(|element| {
                matches!(
                    element.accessible_role(),
                    Some(
                        AccessibleRole::Button
                            | AccessibleRole::TextInput
                            | AccessibleRole::Switch
                            | AccessibleRole::Checkbox
                    )
                )
            })
            .unwrap_or_else(|| panic!("Missing control: {label}"));
        element.mock_single_click(PointerEventButton::Left);
    }

    #[test]
    fn desktop_navigation_fits_supported_sizes_in_one_window() {
        i_slint_backend_testing::init_no_event_loop();
        for (width, height) in [(960., 640.), (1240., 780.)] {
            let ui = MainWindow::new().unwrap();
            ui.window().set_size(slint::LogicalSize::new(width, height));
            let hides = Rc::new(Cell::new(0));
            let calls = hides.clone();
            ui.window().on_close_requested(move || {
                calls.set(calls.get() + 1);
                slint::CloseRequestResponse::HideWindow
            });
            ui.show().unwrap();
            for (label, page) in [
                ("Dashboard", 0),
                ("Rules", 1),
                ("Proxies", 2),
                ("Connections", 3),
                ("Logs", 5),
                ("General", 4),
                ("Modules", 4),
            ] {
                let button = ElementHandle::find_by_accessible_label(&ui, label)
                    .find(|element| element.accessible_role() == Some(AccessibleRole::Button))
                    .unwrap();
                let position = button.absolute_position();
                let size = button.size();
                assert!(position.x >= 0. && position.y >= 0.);
                assert!(position.x + size.width <= width + 0.1);
                assert!(position.y + size.height <= height + 0.1);
                button.mock_single_click(PointerEventButton::Left);
                assert_eq!(ui.get_page(), page);
                if page == 4 {
                    assert_eq!(
                        ui.get_settings_section(),
                        if label == "Modules" { 2 } else { 0 }
                    );
                }
            }
            assert!(
                ElementHandle::find_by_accessible_label(&ui, "Settings")
                    .find(|element| element.accessible_role() == Some(AccessibleRole::Button))
                    .is_none()
            );
            ui.global::<XrayModule>().set_installed(true);
            ElementHandle::find_by_element_id(&ui, "MainWindow::navigation-scroll")
                .next()
                .unwrap()
                .scroll(0., -10000.);
            click(&ui, "General");
            assert_eq!((ui.get_page(), ui.get_settings_section()), (4, 0));
            click(&ui, "Modules");
            assert_eq!((ui.get_page(), ui.get_settings_section()), (4, 2));
            ElementHandle::find_by_element_id(&ui, "MainWindow::navigation-scroll")
                .next()
                .unwrap()
                .scroll(0., 10000.);
            click(&ui, "Logs");
            let logs = ui.global::<TechnicalLogs>();
            assert!(!logs.get_follow());
            click(&ui, "Follow: Off");
            assert!(logs.get_follow());
            click(&ui, "Follow: On");
            assert!(!logs.get_follow());
            assert!(ui.window().size().width <= width as u32);
            assert!(ui.window().size().height <= height as u32);
            ui.window()
                .dispatch_event(slint::platform::WindowEvent::CloseRequested);
            assert_eq!(hides.get(), 1);
            assert!(!ui.window().is_visible());
        }
    }

    #[test]
    fn installed_xray_sections_open_from_the_sidebar_on_first_click() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        ui.show().unwrap();
        let xray = ui.global::<XrayModule>();
        let sections = [
            "Xray Dashboard",
            "Xray Profiles",
            "Xray Ports",
            "Xray DNS",
            "Xray Fallbacks",
            "Xray Connections",
            "Xray Logs",
        ];
        for label in sections {
            assert!(
                ElementHandle::find_by_accessible_label(&ui, label)
                    .next()
                    .is_none()
            );
        }

        xray.set_installed(true);
        assert!(
            ElementHandle::find_by_accessible_label(&ui, "NETWORK")
                .next()
                .is_none()
        );
        let sidebar_y = |label| {
            ElementHandle::find_by_accessible_label(&ui, label)
                .find(|element| element.accessible_role() == Some(AccessibleRole::Button))
                .unwrap()
                .absolute_position()
                .y
        };
        for pair in [
            "PROXY",
            "Rules",
            "Connections",
            "Logs",
            "X-RAY",
            "Xray Logs",
            "SETTINGS",
            "General",
            "Modules",
        ]
        .windows(2)
        {
            assert!(sidebar_y(pair[0]) < sidebar_y(pair[1]));
        }
        for (heading, links) in [
            ("PROXY", &["Dashboard", "Connections", "Logs"][..]),
            ("X-RAY", &["Xray Dashboard"]),
            ("SETTINGS", &["General", "Modules"]),
        ] {
            let group = ElementHandle::find_by_accessible_label(&ui, heading)
                .find(|element| element.accessible_role() == Some(AccessibleRole::Button))
                .unwrap();
            assert_eq!(group.accessible_expanded(), Some(true));
            group.mock_single_click(PointerEventButton::Left);
            assert_eq!(group.accessible_expanded(), Some(false));
            for link in links {
                assert!(
                    ElementHandle::find_by_accessible_label(&ui, link)
                        .find(|element| element.accessible_role() == Some(AccessibleRole::Button))
                        .is_none()
                );
            }
            assert_eq!(ui.get_page(), 0);
            group.mock_single_click(PointerEventButton::Left);
            assert_eq!(group.accessible_expanded(), Some(true));
        }

        let settings = ElementHandle::find_by_accessible_label(&ui, "General")
            .find(|element| element.accessible_role() == Some(AccessibleRole::Button))
            .unwrap();
        let sidebar_x = settings.absolute_position().x;
        for (section, label) in sections.into_iter().enumerate() {
            let button = ElementHandle::find_by_accessible_label(&ui, label)
                .find(|element| element.accessible_role() == Some(AccessibleRole::Button))
                .unwrap();
            assert!((button.absolute_position().x - sidebar_x).abs() < 24.);
            assert_eq!(button.size().height, settings.size().height);
            button.mock_single_click(PointerEventButton::Left);
            assert_eq!(ui.get_page(), 6);
            assert_eq!(xray.get_section(), section as i32);
        }
        ui.window().set_size(slint::LogicalSize::new(960., 640.));
        ui.set_page(0);
        ui.window()
            .dispatch_event(slint::platform::WindowEvent::PointerScrolled {
                position: slint::LogicalPosition::new(90., 455.),
                delta_x: 0.,
                delta_y: -1000.,
            });
        click(&ui, "Xray Logs");
        assert_eq!(ui.get_page(), 6);
        assert_eq!(xray.get_section(), 6);
    }

    #[test]
    fn module_header_actions_and_dns_refresh_work_on_first_click() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        let xray = ui.global::<XrayModule>();
        xray.set_installed(true);
        xray.set_version("26.10.31".into());
        xray.set_hpwnr_installed(true);
        xray.set_hpwnr_version("1.0.3".into());
        ui.set_page(4);
        ui.set_settings_section(2);
        let checks = Rc::new(Cell::new(0));
        xray.on_check_hpwnr_updates({
            let checks = checks.clone();
            move || checks.set(checks.get() + 1)
        });
        ui.show().unwrap();
        let check_all = Rc::new(Cell::new(0));
        xray.on_check_all_modules({
            let count = check_all.clone();
            move || count.set(count.get() + 1)
        });
        click(&ui, "Check all modules for updates");
        assert_eq!(check_all.get(), 1);
        click(&ui, "Check for hpwnr updates");
        assert_eq!(checks.get(), 1);
        xray.set_busy(true);
        click(&ui, "Check all modules for updates");
        assert_eq!(check_all.get(), 1);
        click(&ui, "Check for hpwnr updates");
        assert_eq!(checks.get(), 1);
        xray.set_busy(false);
        let updates = Rc::new(Cell::new(0));
        xray.on_update_hpwnr({
            let updates = updates.clone();
            move || updates.set(updates.get() + 1)
        });
        xray.set_hpwnr_latest_version("1.0.4".into());
        click(&ui, "Update to 1.0.4 · hpwnr");
        assert_eq!(updates.get(), 1);
        assert!(
            ElementHandle::find_by_accessible_label(&ui, "Open X-RAY")
                .next()
                .is_none()
        );
        click(&ui, "Xray Dashboard");
        assert_eq!(ui.get_page(), 6);
        xray.set_section(3);
        xray.set_hosts(slint::ModelRc::new(slint::VecModel::from(vec![
            XrayHostRow {
                host: "example.test".into(),
                address: "203.0.113.1".into(),
            },
        ])));
        let refreshes = Rc::new(Cell::new(0));
        xray.on_refresh_hosts({
            let refreshes = refreshes.clone();
            move || refreshes.set(refreshes.get() + 1)
        });
        click(&ui, "Refresh");
        assert_eq!(refreshes.get(), 1);
        xray.set_busy(true);
        click(&ui, "Refresh");
        assert_eq!(refreshes.get(), 1);
    }

    #[test]
    fn module_menu_guards_running_xray_and_confirms_removal_at_both_widths() {
        i_slint_backend_testing::init_no_event_loop();
        for (width, height) in [(960., 640.), (1240., 780.)] {
            let ui = MainWindow::new().unwrap();
            ui.window().set_size(slint::LogicalSize::new(width, height));
            let xray = ui.global::<XrayModule>();
            xray.set_installed(true);
            xray.set_hpwnr_installed(true);
            xray.set_running(true);
            ui.set_page(4);
            ui.set_settings_section(2);
            let opened = Rc::new(Cell::new(None));
            xray.on_open_module_folder({
                let opened = opened.clone();
                move |hpwnr| opened.set(Some(hpwnr))
            });
            let removed = Rc::new(Cell::new(None));
            xray.on_remove_module({
                let removed = removed.clone();
                move |hpwnr| removed.set(Some(hpwnr))
            });
            ui.show().unwrap();
            click(&ui, "More options for Xray-core");
            for label in ["Reinstall", "Remove"] {
                let item = ElementHandle::find_by_accessible_label(&ui, label)
                    .find(|item| item.accessible_role() == Some(AccessibleRole::Button))
                    .unwrap();
                assert_eq!(item.accessible_enabled(), Some(false));
            }
            click(&ui, "Open folder");
            assert_eq!(opened.get(), Some(false));
            click(&ui, "More options for hpwnr");
            click(&ui, "Remove");
            assert_eq!(removed.get(), None);
            click(&ui, "Cancel");
            assert_eq!(removed.get(), None);
            click(&ui, "More options for hpwnr");
            click(&ui, "Remove");
            click(&ui, "Remove module");
            assert_eq!(removed.get(), Some(true));
        }
    }

    #[test]
    fn xray_profiles_are_managed_from_the_sidebar_profiles_page() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        let xray = ui.global::<XrayModule>();
        xray.set_installed(true);
        let profile = |id: &str, name: &str| XrayProfileRow {
            id: id.into(),
            name: name.into(),
            ..Default::default()
        };
        xray.set_profiles(slint::ModelRc::new(slint::VecModel::from(vec![profile(
            "manual-id",
            "Manual node",
        )])));
        xray.set_subscriptions(slint::ModelRc::new(slint::VecModel::from(vec![
            XraySubscriptionGroup {
                id: "source-id".into(),
                name: "Subscription 1".into(),
                profiles: slint::ModelRc::new(slint::VecModel::from(vec![profile(
                    "subscription-id",
                    "Subscription node",
                )])),
                ..Default::default()
            },
        ])));
        let selected = Rc::new(Cell::new(slint::SharedString::default()));
        xray.on_activate_profile({
            let selected = selected.clone();
            move |id| selected.set(id)
        });
        ui.show().unwrap();
        click(&ui, "Xray Dashboard");
        assert_eq!(xray.get_section(), 0);
        for label in [
            "Enabled profiles",
            "Open Profiles",
            "Change selected profile",
            "Activate Manual node",
            "Activate Subscription node",
        ] {
            assert!(
                ElementHandle::find_by_accessible_label(&ui, label)
                    .next()
                    .is_none(),
                "Unexpected profile control on the Xray Dashboard: {label}"
            );
        }
        click(&ui, "Xray Profiles");
        assert_eq!(ui.get_page(), 6);
        assert_eq!(xray.get_section(), 1);
        click(&ui, "Activate Manual node");
        assert_eq!(selected.take().as_str(), "manual-id");
        click(&ui, "Activate Subscription node");
        assert_eq!(selected.take().as_str(), "subscription-id");
        assert!(
            ElementHandle::find_by_accessible_label(&ui, "Remove Manual node")
                .next()
                .is_some()
        );
    }

    #[cfg(windows)]
    #[test]
    fn local_xray_preview_selects_profiles_and_keeps_core_disabled() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.set_local_build(true);
        ui.set_preview_ui(true);
        ui.window().set_size(slint::LogicalSize::new(960., 640.));
        app::preview::populate_xray(&ui);
        let xray = ui.global::<XrayModule>();
        ui.set_page(6);
        ui.show().unwrap();
        click(&ui, "Local SOCKS settings");
        assert_eq!(xray.get_section(), 2);
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        click(&ui, "Xray Profiles");
        assert_eq!(xray.get_section(), 1);
        click(&ui, "Activate Backup tunnel");
        assert!(
            xray.get_subscriptions()
                .row_data(0)
                .unwrap()
                .profiles
                .row_data(0)
                .unwrap()
                .active
        );
        assert!(xray.get_profiles().row_data(0).unwrap().active);
        click(&ui, "Xray Dashboard");
        assert_eq!(xray.get_section(), 0);
        click(&ui, "Start Xray");
        assert!(!xray.get_running() && !ui.get_active());
        assert!(xray.get_error().contains("disabled in this UI preview"));
    }

    #[test]
    fn xray_profiles_refresh_only_the_clicked_subscription() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        let xray = ui.global::<XrayModule>();
        xray.set_installed(true);
        let profile = |id: &str, name: &str| XrayProfileRow {
            id: id.into(),
            name: name.into(),
            ..Default::default()
        };
        xray.set_profiles(slint::ModelRc::new(slint::VecModel::from(vec![profile(
            "manual-id",
            "Manual node",
        )])));
        xray.set_subscriptions(slint::ModelRc::new(slint::VecModel::from(vec![
            XraySubscriptionGroup {
                id: "source-a".into(),
                name: "Subscription 1".into(),
                profiles: slint::ModelRc::new(slint::VecModel::from(vec![
                    profile("profile-a1", "Node A1"),
                    profile("profile-a2", "Node A2"),
                ])),
                ..Default::default()
            },
            XraySubscriptionGroup {
                id: "source-b".into(),
                name: "Subscription 2".into(),
                profiles: slint::ModelRc::new(slint::VecModel::from(vec![profile(
                    "profile-b1",
                    "Node B1",
                )])),
                ..Default::default()
            },
        ])));
        let refreshed = Rc::new(Cell::new(slint::SharedString::default()));
        xray.on_refresh_subscription({
            let refreshed = refreshed.clone();
            move |id| refreshed.set(id)
        });
        ui.show().unwrap();
        click(&ui, "Xray Profiles");

        for name in ["Manual node", "Node A1", "Node A2", "Node B1"] {
            assert!(
                ElementHandle::find_by_accessible_label(&ui, &format!("Activate {name}"))
                    .next()
                    .is_some()
            );
            assert!(
                ElementHandle::find_by_accessible_label(
                    &ui,
                    &format!("Refresh subscription for {name}"),
                )
                .next()
                .is_none()
            );
        }
        assert!(
            ElementHandle::find_by_accessible_label(&ui, "Refresh Manual Profiles")
                .next()
                .is_none()
        );
        for (label, id) in [
            ("Refresh Subscription 1", "source-a"),
            ("Refresh Subscription 2", "source-b"),
        ] {
            assert_eq!(
                ElementHandle::find_by_accessible_label(&ui, label).count(),
                1
            );
            click(&ui, label);
            assert_eq!(refreshed.take().as_str(), id);
        }
    }

    #[test]
    fn xray_ports_requires_explicit_restart() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        let xray = ui.global::<XrayModule>();
        xray.set_installed(true);
        xray.set_running(true);
        let restarts = Rc::new(Cell::new(0));
        xray.on_restart({
            let restarts = restarts.clone();
            move || restarts.set(restarts.get() + 1)
        });
        ui.show().unwrap();
        click(&ui, "Xray Ports");
        assert_eq!(restarts.get(), 0);
        xray.set_pending(true);
        xray.set_settings_saving(true);
        click(&ui, "Restart");
        assert_eq!(restarts.get(), 0);
        xray.set_settings_saving(false);
        xray.set_port_save_pending(true);
        click(&ui, "Restart");
        assert_eq!(restarts.get(), 0);
        xray.set_port_save_pending(false);
        click(&ui, "Restart");
        assert_eq!(restarts.get(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn xray_accepts_a_custom_resolver_without_selecting_an_exit_profile() {
        use slint::platform::{Key, WindowEvent};

        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        app::preview::populate_xray(&ui);
        let xray = ui.global::<XrayModule>();
        ui.show().unwrap();
        click(&ui, "Xray DNS");
        click(&ui, "Resolver");
        let window = ui.window();
        window.dispatch_event(WindowEvent::KeyPressed {
            text: Key::Control.into(),
        });
        window.dispatch_event(WindowEvent::KeyPressed { text: "a".into() });
        window.dispatch_event(WindowEvent::KeyReleased {
            text: Key::Control.into(),
        });
        let resolver = "https://resolver.example/dns-query";
        window.dispatch_event(WindowEvent::KeyPressed {
            text: resolver.into(),
        });
        assert_eq!(xray.get_dns().as_str(), resolver);
        assert!(xray.get_settings_error().is_empty());
        assert!(
            ElementHandle::find_by_accessible_label(&ui, "DNS exits through")
                .next()
                .is_none()
        );
        let started = Rc::new(Cell::new(false));
        let observed = started.clone();
        xray.on_toggle(move || observed.set(true));
        click(&ui, "Start Xray");
        assert!(started.get());
    }

    #[cfg(windows)]
    #[test]
    fn named_port_editor_commits_on_enter_and_blur_and_escape_restores_the_saved_name() {
        use slint::platform::{Key, WindowEvent};

        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        app::preview::populate_xray(&ui);
        let xray = ui.global::<XrayModule>();
        ui.show().unwrap();
        click(&ui, "Xray Ports");
        let field = |label: &str| {
            ElementHandle::find_by_accessible_label(&ui, label)
                .find(|element| element.accessible_role() == Some(AccessibleRole::TextInput))
                .unwrap_or_else(|| panic!("Missing port field: {label}"))
        };
        let replace = |value: &str| {
            let window = ui.window();
            window.dispatch_event(WindowEvent::KeyPressed {
                text: Key::Control.into(),
            });
            window.dispatch_event(WindowEvent::KeyPressed { text: "a".into() });
            window.dispatch_event(WindowEvent::KeyReleased {
                text: Key::Control.into(),
            });
            window.dispatch_event(WindowEvent::KeyPressed { text: value.into() });
        };
        let key = |key: Key| {
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: key.into() })
        };
        let first = || xray.get_ports().row_data(0).unwrap();
        let assert_caption = |name: &str, number: &str| {
            let caption = format!("New profiles use {name} · {number}.");
            assert!(
                ElementHandle::find_by_accessible_label(&ui, &caption)
                    .next()
                    .is_some(),
                "Missing Ports caption: {caption}"
            );
        };
        assert_caption("Default", "2081");
        field("Port name for Default").mock_single_click(PointerEventButton::Left);
        replace("US");
        assert!(
            !xray
                .invoke_port_draft("default".into(), false, xray.get_port_draft_revision())
                .error
                .is_empty()
        );
        key(Key::Escape);
        assert_eq!(
            field("Port name for Default").accessible_value().as_deref(),
            Some("Default")
        );
        field("Port name for Default").mock_single_click(PointerEventButton::Left);
        replace("Latvia");
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_secs(1));
        assert_eq!(first().name, "Default");
        key(Key::Return);
        assert_eq!(first().name, "Latvia");
        assert_caption("Latvia", "2081");
        field("Port name for Latvia").mock_single_click(PointerEventButton::Left);
        replace("Baltic");
        field("Port number for US").mock_single_click(PointerEventButton::Left);
        assert_eq!(first().name, "Baltic");
        replace("65536");
        assert!(
            !xray
                .invoke_port_draft("us".into(), true, xray.get_port_draft_revision())
                .error
                .is_empty()
        );
        key(Key::Escape);
        assert_eq!(
            field("Port number for US").accessible_value().as_deref(),
            Some("2082")
        );
        let occupied = (0..64)
            .find_map(|_| {
                let tcp = std::net::TcpListener::bind(("127.0.0.1", 0)).ok()?;
                let port = tcp.local_addr().ok()?.port();
                let _udp = std::net::UdpSocket::bind(("127.0.0.1", port)).ok()?;
                Some(tcp)
            })
            .expect("Could not allocate a free TCP+UDP port");
        let number = occupied.local_addr().unwrap().port().to_string();
        replace(&number);
        key(Key::Return);
        assert_eq!(xray.get_ports().row_data(1).unwrap().number, "2082");
        drop(occupied);
        key(Key::Return);
        assert_eq!(
            xray.get_ports().row_data(1).unwrap().number.as_str(),
            number
        );
        assert_eq!(first().id, "default");
        let new_number = xray.get_next_free_port();
        field("Port number for Baltic").mock_single_click(PointerEventButton::Left);
        replace(new_number.as_str());
        key(Key::Return);
        assert_eq!(first().number, new_number);
        assert_caption("Baltic", new_number.as_str());
        click(&ui, "Add port");
        let added = xray.get_ports().row_data(2).unwrap();
        click(&ui, &format!("Remove port {}", added.name));
        assert_eq!(xray.get_ports().row_count(), 2);
        click(&ui, "Remove port US");
        let us = xray.get_ports().row_data(1).unwrap();
        assert_eq!(us.used_count, 2);
        assert!(us.delete_error.contains("Backup tunnel"));
        click(&ui, "Open profile Backup tunnel");
        assert_eq!(xray.get_section(), 1);
        click(&ui, "Xray Ports");
        assert_caption("Baltic", new_number.as_str());
    }

    #[cfg(windows)]
    #[test]
    fn profile_selects_a_named_port_and_disables_the_selector_when_only_default_remains() {
        use slint::platform::{Key, WindowEvent};

        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        app::preview::populate_xray(&ui);
        ui.show().unwrap();
        click(&ui, "Xray Profiles");

        let selector = |name: &str| {
            ElementHandle::find_by_accessible_label(&ui, &format!("Port for {name}"))
                .find(|e| e.accessible_role() == Some(AccessibleRole::Combobox))
                .expect("Profile port selector")
        };
        let option = |label: &str| {
            ElementHandle::find_by_accessible_label(&ui, label)
                .find(|e| e.accessible_role() == Some(AccessibleRole::Button))
        };
        let press = |key: Key| {
            let text: slint::SharedString = key.into();
            ui.window()
                .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
            ui.window()
                .dispatch_event(WindowEvent::KeyReleased { text });
        };
        let backup = || selector("Backup tunnel");
        let selected = || backup().accessible_value().unwrap();
        let us = "US · 2082";
        let default = "Default · 2081";
        assert_eq!(selected().as_str(), us);

        backup().mock_single_click(PointerEventButton::Left);
        assert_eq!(backup().accessible_expanded(), Some(true));
        assert!(option(default).is_some());
        for key in [Key::UpArrow, Key::DownArrow, Key::Return, Key::Space] {
            press(key);
            assert_eq!(selected().as_str(), us);
            assert!(option(default).is_some());
        }

        // Click the profile name area beside the trigger, outside the popup.
        let origin = backup().absolute_position();
        let position =
            slint::LogicalPosition::new(origin.x - 24., origin.y + backup().size().height / 2.);
        ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        ui.window().dispatch_event(WindowEvent::PointerPressed {
            position,
            button: PointerEventButton::Left,
        });
        ui.window().dispatch_event(WindowEvent::PointerReleased {
            position,
            button: PointerEventButton::Left,
        });
        assert_eq!(selected().as_str(), us);
        assert_eq!(backup().accessible_expanded(), Some(false));
        assert!(option(default).is_none());
        for key in [Key::Space, Key::Return, Key::UpArrow, Key::DownArrow] {
            press(key);
            assert_eq!(selected().as_str(), us);
            assert!(option(default).is_none());
        }

        backup().mock_single_click(PointerEventButton::Left);
        option(default)
            .unwrap()
            .mock_single_click(PointerEventButton::Left);
        assert_eq!(selected().as_str(), default);
        assert_eq!(backup().accessible_expanded(), Some(false));
        assert!(option(default).is_none());

        selector("US East").mock_single_click(PointerEventButton::Left);
        option(default)
            .unwrap()
            .mock_single_click(PointerEventButton::Left);
        click(&ui, "Xray Ports");
        click(&ui, "Remove port US");
        assert_eq!(ui.global::<XrayModule>().get_ports().row_count(), 1);
        click(&ui, "Xray Profiles");
        assert_eq!(backup().accessible_enabled(), Some(false));
        backup().mock_single_click(PointerEventButton::Left);
        assert_eq!(backup().accessible_expanded(), Some(false));
        assert!(option(default).is_none());
        assert_eq!(selected().as_str(), default);
    }
    #[test]
    fn bound_profile_link_reveals_and_focuses_its_row_in_a_long_subscription() {
        use slint::{
            ModelRc, VecModel,
            platform::{Key, WindowEvent},
        };

        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(960., 640.));
        let xray = ui.global::<XrayModule>();
        xray.set_installed(true);
        let profiles = (1..=30)
            .map(|index| XrayProfileRow {
                id: format!("p-{index}").into(),
                name: format!("Server {index}").into(),
                port_index: i32::from(index == 30),
                ..Default::default()
            })
            .collect::<Vec<_>>();
        xray.set_subscriptions(ModelRc::new(VecModel::from(vec![XraySubscriptionGroup {
            id: "source".into(),
            name: "My subscription".into(),
            profiles: ModelRc::new(VecModel::from(profiles)),
            ..Default::default()
        }])));
        xray.set_port_labels(ModelRc::new(VecModel::from(vec![
            "Default · 2081".into(),
            "US · 2082".into(),
        ])));
        xray.set_ports(ModelRc::new(VecModel::from(vec![
            XrayPortRow {
                id: "default".into(),
                name: "Default".into(),
                number: "2081".into(),
                is_default: true,
                ..Default::default()
            },
            XrayPortRow {
                id: "us".into(),
                name: "US".into(),
                number: "2082".into(),
                used_count: 1,
                users: ModelRc::new(VecModel::from(vec![XrayPortUser {
                    id: "p-30".into(),
                    name: "Server 30".into(),
                }])),
                delete_error: "Used by Server 30. Unbind it first, then delete.".into(),
                ..Default::default()
            },
        ])));
        let target_activated = Rc::new(Cell::new(false));
        xray.on_activate_profile({
            let target_activated = target_activated.clone();
            move |id| target_activated.set(id == "p-30")
        });
        ui.set_page(6);
        xray.set_section(1);
        ui.show().unwrap();
        let target = || {
            ElementHandle::find_by_accessible_label(&ui, "Activate Server 30")
                .find(|e| e.accessible_role() == Some(AccessibleRole::Switch))
        };
        assert!(
            ElementHandle::find_by_accessible_label(&ui, "Activate Server 1")
                .next()
                .is_some()
        );
        assert!(target().is_none_or(|row| row.absolute_position().y > 640.));
        xray.set_section(2);
        click(&ui, "Open profile Server 30");
        assert_eq!(xray.get_section(), 1);
        // Flush the new page's layout before advancing the one-shot reveal.
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::ZERO);
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(20));
        let target = target().expect("the linked profile is visible after navigation");
        let y = target.absolute_position().y;
        assert!(y >= 90. && y + target.size().height <= 640., "row y={y}");
        ui.window().dispatch_event(WindowEvent::KeyPressed {
            text: Key::Space.into(),
        });
        assert!(
            target_activated.get(),
            "the revealed profile switch must own keyboard focus"
        );
    }

    #[test]
    fn xray_geo_picker_selects_and_removes_a_tag_on_first_click() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        let xray = ui.global::<XrayModule>();
        xray.set_installed(true);
        let ru = slint::ModelRc::new(slint::VecModel::from(vec![slint::SharedString::from("ru")]));
        xray.set_geo_ip_suggestions(ru.clone());
        let filtered = Rc::new(Cell::new(None));
        xray.on_filter_geo_tags({
            let filtered = filtered.clone();
            move |geosite, query| filtered.set(Some((geosite, query)))
        });
        let selected = Rc::new(Cell::new(None));
        xray.on_select_geo_tag({
            let selected = selected.clone();
            let weak = ui.as_weak();
            move |geosite, tag| {
                selected.set(Some((geosite, tag)));
                let ui = weak.unwrap();
                let xray = ui.global::<XrayModule>();
                xray.set_geo_ip_selected(ru.clone());
                xray.set_geo_ip_query("".into());
            }
        });
        let removed = Rc::new(Cell::new(None));
        xray.on_remove_geo_tag({
            let removed = removed.clone();
            let weak = ui.as_weak();
            move |geosite, tag| {
                removed.set(Some((geosite, tag)));
                weak.unwrap()
                    .global::<XrayModule>()
                    .set_geo_ip_selected(slint::ModelRc::default());
            }
        });

        ui.show().unwrap();
        click(&ui, "Xray Fallbacks");
        let suggestion = || ElementHandle::find_by_accessible_label(&ui, "Add GeoIP ru").next();
        assert!(suggestion().is_none());
        click(&ui, "GeoIP");
        ui.window()
            .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "r".into() });
        assert_eq!(filtered.take(), Some((false, "r".into())));
        let field = ElementHandle::find_by_accessible_label(&ui, "GeoIP")
            .find(|element| element.accessible_role() == Some(AccessibleRole::TextInput))
            .unwrap();
        let option = suggestion().unwrap();
        assert!(option.absolute_position().y >= field.absolute_position().y + field.size().height);
        option.mock_single_click(PointerEventButton::Left);
        assert_eq!(selected.take(), Some((false, "ru".into())));
        assert!(suggestion().is_none());
        click(&ui, "Remove GeoIP ru");
        assert_eq!(removed.take(), Some((false, "ru".into())));
        assert!(
            ElementHandle::find_by_accessible_label(&ui, "Remove GeoIP ru")
                .next()
                .is_none()
        );
    }

    #[test]
    fn first_click_activates_buttons_navigation_and_dialog_without_focus_interception() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        ui.show().unwrap();
        let calls = Rc::new(Cell::new(0));
        ui.on_add_proxy({
            let calls = calls.clone();
            let weak = ui.as_weak();
            move || {
                calls.set(calls.get() + 1);
                weak.unwrap().set_dialog(1);
            }
        });
        let saves = Rc::new(Cell::new(0));
        ui.on_save_proxy({
            let saves = saves.clone();
            move || saves.set(saves.get() + 1)
        });
        let toggles = Rc::new(Cell::new(0));
        ui.on_toggle({
            let toggles = toggles.clone();
            move || toggles.set(toggles.get() + 1)
        });
        ui.on_close_dialog({
            let weak = ui.as_weak();
            move || weak.unwrap().set_dialog(0)
        });

        for name in ["Local", "Fallback"] {
            assert!(
                ElementHandle::find_by_accessible_label(
                    &ui,
                    &format!("{name} · Fixed route: Direct")
                )
                .next()
                .is_some()
            );
            assert!(
                ElementHandle::find_by_accessible_label(&ui, &format!("Rule {name}"))
                    .all(|element| element.accessible_role() != Some(AccessibleRole::Switch))
            );
        }
        click(&ui, "View Rules");
        assert_eq!(ui.get_page(), 1);
        assert_eq!(ui.get_dialog(), 0);
        click(&ui, "Dashboard");
        click(&ui, "View Proxies");
        assert_eq!(ui.get_page(), 2);
        assert_eq!(ui.get_dialog(), 0);
        click(&ui, "Add Proxy");
        assert_eq!(calls.get(), 1, "the first click must open the editor");
        assert_eq!(ui.get_dialog(), 1);
        click(&ui, "Add Proxy");
        assert_eq!(calls.get(), 1, "a modal must block controls behind it");
        click(&ui, "Proxy Name");
        ui.window()
            .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: "X".into() });
        assert_eq!(
            ui.get_form_name(),
            "X",
            "a single click must focus the field"
        );
        click(&ui, "Save");
        assert_eq!(
            saves.get(),
            1,
            "moving focus out of a field must not swallow a click"
        );
        ui.window()
            .dispatch_event(slint::platform::WindowEvent::KeyPressed {
                text: slint::platform::Key::Return.into(),
            });
        assert_eq!(saves.get(), 2, "keyboard activation must still work");
        click(&ui, "Cancel");
        assert_eq!(ui.get_dialog(), 0);
        click(&ui, "Rules");
        assert_eq!(ui.get_page(), 1);
        click(&ui, "Proxies");
        assert_eq!(ui.get_page(), 2);
        click(&ui, "Dashboard");
        click(&ui, "Routing");
        assert_eq!(toggles.get(), 1);
        ui.set_busy(true);
        click(&ui, "Routing");
        assert_eq!(toggles.get(), 1, "busy controls must remain disabled");
    }

    #[test]
    fn local_network_card_is_always_first_and_can_only_edit_cidrs() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        ui.set_page(1);
        ui.show().unwrap();
        let card = ElementHandle::find_by_element_id(&ui, "MainWindow::local-network-card")
            .next()
            .expect("The fixed local route must exist even with an empty profile");
        let labels = card.query_descendants().find_all();
        assert!(
            labels
                .iter()
                .any(|element| element.accessible_label().as_deref() == Some("1. Local"))
        );
        assert!(
            labels
                .iter()
                .any(|element| element.accessible_label().as_deref() == Some("Direct"))
        );
        assert_eq!(
            labels
                .iter()
                .filter(|element| element.accessible_enabled() != Some(false))
                .filter_map(|element| {
                    match element.accessible_role() {
                        Some(
                            AccessibleRole::Button
                            | AccessibleRole::Switch
                            | AccessibleRole::Checkbox
                            | AccessibleRole::TextInput,
                        ) => element.accessible_label(),
                        _ => None,
                    }
                })
                .collect::<Vec<_>>(),
            ["Edit local network"],
            "The local route must only expose CIDR editing"
        );
        let local_switch = labels
            .iter()
            .find(|element| element.accessible_label().as_deref() == Some("Rule Local"))
            .unwrap();
        assert_eq!(local_switch.accessible_enabled(), Some(false));
        assert!(!labels.iter().any(|element| {
            element
                .accessible_label()
                .is_some_and(|label| label.starts_with("Move local rule"))
        }));

        ui.set_rules(slint::ModelRc::new(slint::VecModel::from(
            ["Game", "Apps", "Other"]
                .into_iter()
                .enumerate()
                .map(|(index, name)| crate::RuleRow {
                    id: name.into(),
                    name: name.into(),
                    route: "Direct".into(),
                    enabled: true,
                    priority: index as i32 + 2,
                })
                .collect::<Vec<_>>(),
        )));
        let game = ElementHandle::find_by_accessible_label(&ui, "2. Game")
            .next()
            .unwrap();
        let fallback = ElementHandle::find_by_element_id(&ui, "MainWindow::fallback-card")
            .next()
            .unwrap();
        assert!(card.absolute_position().y + card.size().height <= game.absolute_position().y);
        assert!(game.absolute_position().y < fallback.absolute_position().y);
        let center = |label: &str| {
            let control = ElementHandle::find_by_accessible_label(&ui, label)
                .next()
                .unwrap();
            let position = control.absolute_position();
            let size = control.size();
            (position.x + size.width / 2., position.y + size.height / 2.)
        };
        let (switch_x, _) = center("Rule Local");
        let (actions_x, _) = center("Edit local network");
        for (switch, actions) in [
            ("Rule Local", "Edit local network"),
            ("Rule Game", "Actions for rule Game"),
            ("Rule Fallback", "Edit fallback route"),
        ] {
            let (x, y) = center(switch);
            assert_eq!((x, y), (switch_x, center(actions).1));
            assert_eq!(center(actions).0, actions_x);
        }

        let moved = Rc::new(Cell::new(0));
        let offset = moved.clone();
        ui.on_move_rule(move |id, direction| {
            assert_eq!(id, "Game");
            offset.set(direction);
        });
        click(&ui, "Actions for rule Game");
        let first_up = ElementHandle::find_by_accessible_label(&ui, "Move rule up")
            .next()
            .unwrap();
        assert_eq!(
            first_up.accessible_enabled(),
            Some(false),
            "An ordinary rule cannot move above the fixed route"
        );
        click(&ui, "Move rule down");
        assert_eq!(moved.get(), 1, "The menu moves the rule one position");

        let start = slint::LogicalPosition::new(
            card.absolute_position().x + 28.,
            game.absolute_position().y + game.size().height / 2.,
        );
        let end = slint::LogicalPosition::new(start.x, start.y + card.size().height * 2.);
        use slint::platform::WindowEvent;
        ui.window().dispatch_event(WindowEvent::PointerPressed {
            position: start,
            button: PointerEventButton::Left,
        });
        let floating = ElementHandle::find_by_element_id(&ui, "MainWindow::floating-rule")
            .next()
            .expect("The rule is lifted as soon as the grip is pressed");
        let initial_y = floating.absolute_position().y;
        ui.window().dispatch_event(WindowEvent::PointerMoved {
            position: slint::LogicalPosition::new(start.x, start.y + 19.),
        });
        assert_eq!(floating.absolute_position().y, initial_y + 19.);
        assert_eq!(moved.get(), 1, "Dragging must not save until drop");
        ui.window()
            .dispatch_event(WindowEvent::PointerMoved { position: end });
        assert_eq!(floating.absolute_position().y, initial_y + end.y - start.y);
        ui.window().dispatch_event(WindowEvent::PointerReleased {
            position: end,
            button: PointerEventButton::Left,
        });
        assert_eq!(moved.get(), 2, "Dragging moves across multiple positions");
        assert_eq!(
            ElementHandle::find_by_element_id(&ui, "MainWindow::floating-rule").count(),
            0
        );
        ui.set_busy(true);
        assert!(
            ElementHandle::find_by_element_id(&ui, "MainWindow::local-network-card")
                .next()
                .is_some()
        );
        assert_eq!(ui.get_dialog(), 0);
    }

    #[test]
    fn rule_switch_disclosure_and_application_menu_activate_on_first_click() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        ui.set_rules(slint::ModelRc::new(slint::VecModel::from(vec![
            crate::RuleRow {
                id: "one".into(),
                name: "Game".into(),
                route: "Direct".into(),
                enabled: true,
                priority: 2,
            },
        ])));
        ui.set_page(1);
        ui.show().unwrap();
        let toggles = Rc::new(Cell::new(0));
        let count = toggles.clone();
        ui.on_toggle_rule(move |id| {
            assert_eq!(id, "one");
            count.set(count.get() + 1);
        });
        click(&ui, "Rule Game");
        assert_eq!(toggles.get(), 1);
        ui.set_active(true);
        click(&ui, "Rule Game");
        assert_eq!(
            toggles.get(),
            2,
            "Running routes may be saved for an explicit restart"
        );
        ui.set_busy(true);
        click(&ui, "Rule Game");
        assert_eq!(
            toggles.get(),
            2,
            "Cannot mutate rules during a lifecycle transition"
        );
        ui.set_busy(false);
        ui.set_active(false);
        click(&ui, "Dashboard");
        click(&ui, "Rule Game");
        assert_eq!(toggles.get(), 3, "The Dashboard switch edits the same rule");
        click(&ui, "Rules");
        let weak = ui.as_weak();
        ui.on_add_rule(move || weak.unwrap().set_dialog(2));
        click(&ui, "Add Routing Rule");
        assert_eq!(ui.get_dialog(), 2);
        let protocol = ElementHandle::find_by_element_id(&ui, "ThemedComboBox::control")
            .find(|control| control.accessible_value().as_deref() == Some("TCP + UDP"))
            .expect("Protocol selector");
        protocol.mock_single_click(PointerEventButton::Left);
        assert_eq!(protocol.accessible_expanded(), Some(true));
        for key in [
            slint::platform::Key::DownArrow,
            slint::platform::Key::Return,
        ] {
            ui.window()
                .dispatch_event(slint::platform::WindowEvent::KeyPressed { text: key.into() });
        }
        assert_eq!(ui.get_form_protocol(), 1);
        click(&ui, "Additional conditions");
        assert!(ui.get_form_advanced());
        click(&ui, "Additional conditions");
        assert!(!ui.get_form_advanced());
        let choice = Rc::new(Cell::new(-1));
        let selected = choice.clone();
        ui.on_add_application(move |index| selected.set(index));
        for (index, label) in ["Manual entry", "Running processes", "Executable path"]
            .into_iter()
            .enumerate()
        {
            click(&ui, "Add application");
            click(&ui, label);
            assert_eq!(choice.get(), index as i32);
        }
        ui.set_dialog(1);
        let calls = Rc::new(Cell::new(0));
        let count = calls.clone();
        ui.on_probe_proxy_form(move || count.set(count.get() + 1));
        click(&ui, "Check");
        assert_eq!(calls.get(), 1);
        ui.set_probe_busy(true);
        click(&ui, "Checking…");
        assert_eq!(calls.get(), 1);
        ui.set_dialog(0);
        ui.set_page(4);
        let calls = Rc::new(Cell::new(0));
        let count = calls.clone();
        ui.on_set_autostart(move |_| count.set(count.get() + 1));
        let settings = ElementHandle::find_by_element_id(&ui, "MainWindow::settings-scroll")
            .next()
            .unwrap();
        // Slint exposes the Startup switch to accessibility once its row is visible.
        settings.scroll(0., -settings.size().height);
        i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_millis(250));
        let startup =
            ElementHandle::find_by_accessible_label(&ui, "Start when I sign in to Windows")
                .find(|element| element.accessible_role() == Some(AccessibleRole::Switch))
                .expect("Startup switch visible after scrolling General settings");
        startup.mock_single_click(PointerEventButton::Left);
        assert_eq!(calls.get(), 1);
        assert!(ui.get_autostart_enabled());
    }

    #[test]
    fn every_condition_list_has_a_separate_remove_button_with_an_eight_pixel_gap() {
        i_slint_backend_testing::init_no_event_loop();
        for (kind, value) in [
            (0, "DeleteMe.exe"),
            (1, "C:\\Games\\DeleteMe.exe"),
            (2, "*.delete.test"),
            (3, "192.0.2.0/24"),
            (4, "4242"),
        ] {
            let ui = MainWindow::new().unwrap();
            ui.window().set_size(slint::LogicalSize::new(1240., 780.));
            ui.set_dialog(2);
            ui.set_form_show_paths(kind == 1);
            ui.set_form_advanced(kind >= 2);
            let rows = slint::ModelRc::new(slint::VecModel::from(vec![slint::SharedString::from(
                value,
            )]));
            match kind {
                0 => ui.set_form_processes(rows),
                1 => ui.set_form_paths(rows),
                2 => ui.set_form_domains(rows),
                3 => ui.set_form_networks(rows),
                _ => ui.set_form_ports(rows),
            }
            let calls = Rc::new(Cell::new(0));
            let count = calls.clone();
            let weak = ui.as_weak();
            ui.on_remove_condition(move |actual, index| {
                assert_eq!((actual, index), (kind, 0));
                count.set(count.get() + 1);
                let ui = weak.unwrap();
                let empty = slint::ModelRc::new(slint::VecModel::<slint::SharedString>::default());
                match actual {
                    0 => ui.set_form_processes(empty),
                    1 => ui.set_form_paths(empty),
                    2 => ui.set_form_domains(empty),
                    3 => ui.set_form_networks(empty),
                    _ => ui.set_form_ports(empty),
                }
            });
            ui.show().unwrap();
            let scroll = ElementHandle::find_by_element_id(&ui, "MainWindow::rule-scroll")
                .next()
                .unwrap();
            let remove_label = format!("Remove {value}");
            let find_remove = || ElementHandle::find_by_accessible_label(&ui, &remove_label).next();
            let remove = find_remove()
                .or_else(|| {
                    scroll.scroll(0., -500.);
                    find_remove()
                })
                .unwrap_or_else(|| panic!("Missing removal control for kind {kind}: {value}"));
            let scroll_bottom = scroll.absolute_position().y + scroll.size().height;
            let button_bottom = remove.absolute_position().y + remove.size().height;
            if button_bottom > scroll_bottom {
                scroll.scroll(0., scroll_bottom - button_bottom - 8.);
            }
            let field = ElementHandle::find_by_element_id(&ui, "ListEditor::value-field")
                .find(|field| {
                    field
                        .query_descendants()
                        .find_all()
                        .iter()
                        .any(|text| text.accessible_value().as_deref() == Some(value))
                })
                .expect("Missing condition value field");
            let field_right = field.absolute_position().x + field.size().width;
            assert!(
                remove.absolute_position().x - field_right >= 7.9,
                "Delete button overlaps field for kind {kind}"
            );
            remove.mock_single_click(PointerEventButton::Left);
            assert_eq!(
                calls.get(),
                1,
                "Delete must work on the first click for kind {kind}"
            );
            assert_eq!(
                ElementHandle::find_by_accessible_label(&ui, &remove_label).count(),
                0
            );
            ui.hide().unwrap();
        }
    }

    #[test]
    fn long_rule_form_scrolls_to_a_fully_visible_clickable_last_control() {
        i_slint_backend_testing::init_no_event_loop();
        for (width, height) in [(960., 640.), (1120., 700.), (1240., 780.)] {
            let ui = MainWindow::new().unwrap();
            ui.window().set_size(slint::LogicalSize::new(width, height));
            ui.set_dialog(2);
            let rows = |values: &[&str]| {
                slint::ModelRc::new(slint::VecModel::from(
                    values
                        .iter()
                        .map(|value| slint::SharedString::from(*value))
                        .collect::<Vec<_>>(),
                ))
            };
            ui.set_form_processes(rows(&["destiny2.exe", "destiny2launcher.exe", "steam.exe"]));
            ui.set_form_domains(rows(&[
                "*.steamserver.net",
                "*.deadorbit.net",
                "*.gravityshavings.net",
            ]));
            ui.set_form_show_paths(true);
            ui.set_form_paths(rows(&["C:\\Games\\Destiny 2\\destiny2.exe"]));
            ui.set_form_advanced(true);
            ui.set_form_networks(rows(&["192.0.2.0/24", "2001:db8::/32"]));
            ui.set_form_ports(rows(&["80", "443", ""]));
            let weak = ui.as_weak();
            ui.on_edit_condition(move |kind, index, text| {
                assert_eq!(kind, 4);
                let ports = weak.unwrap().get_form_ports();
                ports
                    .as_any()
                    .downcast_ref::<slint::VecModel<slint::SharedString>>()
                    .unwrap()
                    .set_row_data(index as usize, text);
            });
            ui.show().unwrap();
            let scroll = ElementHandle::find_by_element_id(&ui, "MainWindow::rule-scroll")
                .next()
                .unwrap();
            scroll.scroll(0., -10000.);
            i_slint_backend_testing::mock_elapsed_time(std::time::Duration::from_secs(1));
            let field = ElementHandle::find_by_accessible_label(&ui, "Ports · row 3")
                .next()
                .unwrap();
            let bounds = (scroll.absolute_position(), scroll.size());
            let bottom = field.absolute_position().y + field.size().height;
            assert!(
                field.absolute_position().y >= bounds.0.y && bottom <= bounds.0.y + bounds.1.height,
                "Last control clipped at {width}x{height}: {bottom} outside {bounds:?}"
            );
            field.mock_single_click(PointerEventButton::Left);
            ui.window()
                .dispatch_event(slint::platform::WindowEvent::KeyPressed {
                    text: "12345".into(),
                });
            assert!(
                ui.get_form_ports().row_data(2).as_deref() == Some("12345"),
                "Last field must focus on the first click"
            );
            ui.hide().unwrap();
        }
    }

    #[test]
    fn update_banner_installs_while_routing_runs_and_blocks_conflicting_actions() {
        i_slint_backend_testing::init_no_event_loop();
        let ui = MainWindow::new().unwrap();
        ui.window().set_size(slint::LogicalSize::new(1240., 780.));
        ui.set_update_available(true);
        ui.set_update_version(true_proxy::updates::VERSION.into());
        ui.show().unwrap();
        let calls = Rc::new(Cell::new(0));
        let count = calls.clone();
        ui.on_update_now(move || count.set(count.get() + 1));
        click(&ui, "Install and Restart");
        assert_eq!(calls.get(), 1);
        ui.set_update_ready(true);
        ui.set_active(true);
        click(&ui, "Install and Restart");
        assert_eq!(calls.get(), 2);
        ui.set_active(false);
        ui.set_busy(true);
        click(&ui, "Install and Restart");
        assert_eq!(calls.get(), 2);
        ui.set_busy(false);
        click(&ui, "Install and Restart");
        assert_eq!(calls.get(), 3);
        ui.set_update_busy(true);
        click(&ui, "Please wait…");
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn release_notes_dialog_displays_all_missed_versions_in_both_themes_and_sizes() {
        use slint::{ModelRc, VecModel};
        i_slint_backend_testing::init_no_event_loop();
        for dark in [true, false] {
            for (width, height) in [(1240., 780.), (960., 640.)] {
                let ui = MainWindow::new().unwrap();
                ui.window().set_size(slint::LogicalSize::new(width, height));
                ui.set_dark_theme(dark);
                ui.set_page(4);
                ui.set_settings_section(0);
                ui.set_update_available(true);
                ui.set_update_version("0.12.17".into());
                ui.set_update_release_notes("• Latest change.".into());
                ui.set_update_release_entries(ModelRc::new(VecModel::from(vec![
                    ReleaseNoteItem {
                        version: "0.12.17".into(),
                        notes: "• Latest change.".into(),
                    },
                    ReleaseNoteItem {
                        version: "0.12.16".into(),
                        notes: "".into(),
                    },
                    ReleaseNoteItem {
                        version: "0.12.15".into(),
                        notes: "• Earlier change.".into(),
                    },
                ])));
                ui.show().unwrap();
                let scroll = ElementHandle::find_by_element_id(&ui, "MainWindow::settings-scroll")
                    .next()
                    .unwrap();
                scroll.scroll(0., -scroll.size().height);
                click(&ui, "What's new");
                assert_eq!(ui.get_dialog(), 5);
                for expected in [
                    "True Proxy 0.12.17 · 3 releases",
                    "v0.12.17",
                    "v0.12.16",
                    "v0.12.15",
                    "• Latest change.",
                    "No release notes were provided for this version.",
                    "• Earlier change.",
                ] {
                    assert!(
                        ElementHandle::find_by_accessible_label(&ui, expected)
                            .next()
                            .is_some(),
                        "Missing '{expected}' in What's new dialog (dark={dark}, {width}x{height})"
                    );
                }
                click(&ui, "Close release notes");
                assert_eq!(ui.get_dialog(), 0);
                ui.hide().unwrap();
            }
        }
    }

    #[test]
    fn xray_profiles_confirm_removing_subscription_and_manual_profiles() {
        use slint::{ModelRc, VecModel};
        i_slint_backend_testing::init_no_event_loop();
        for dark in [true, false] {
            for (width, height) in [(1240., 780.), (960., 640.)] {
                let ui = MainWindow::new().unwrap();
                ui.window().set_size(slint::LogicalSize::new(width, height));
                ui.set_dark_theme(dark);
                let xray = ui.global::<XrayModule>();
                xray.set_installed(true);
                let profile = |id: &str, name: &str| XrayProfileRow {
                    id: id.into(),
                    name: name.into(),
                    ..Default::default()
                };
                xray.set_profiles(ModelRc::new(VecModel::from(vec![profile(
                    "manual-1",
                    "Manual node",
                )])));
                xray.set_subscriptions(ModelRc::new(VecModel::from(vec![
                    XraySubscriptionGroup {
                        id: "sub-a".into(),
                        name: "Subscription 1".into(),
                        profiles: ModelRc::new(VecModel::from(vec![profile("a-1", "Node A1")])),
                        ..Default::default()
                    },
                    XraySubscriptionGroup {
                        id: "sub-b".into(),
                        name: "Subscription 2".into(),
                        profiles: ModelRc::default(),
                        ..Default::default()
                    },
                ])));
                let removed_sub = Rc::new(Cell::new(slint::SharedString::default()));
                let cleared_manual = Rc::new(Cell::new(0usize));
                xray.on_remove_subscription({
                    let removed_sub = removed_sub.clone();
                    move |id| removed_sub.set(id)
                });
                xray.on_clear_manual_profiles({
                    let cleared_manual = cleared_manual.clone();
                    move || cleared_manual.set(cleared_manual.get() + 1)
                });
                ui.show().unwrap();
                click(&ui, "Xray Profiles");

                // Cancel keeps subscription untouched.
                click(&ui, "Remove Subscription 1");
                click(&ui, "Cancel remove Subscription 1");
                assert_eq!(removed_sub.take().as_str(), "");

                // Confirm removes the exact clicked subscription (including an empty one).
                click(&ui, "Remove Subscription 2");
                click(&ui, "Confirm remove Subscription 2");
                assert_eq!(removed_sub.take().as_str(), "sub-b");

                // Confirm clears all manual profiles.
                let scroll = ElementHandle::find_by_element_id(&ui, "XrayView::settings-scroll")
                    .next()
                    .unwrap();
                scroll.scroll(0., -scroll.size().height);
                click(&ui, "Remove all manual profiles");
                scroll.scroll(0., -scroll.size().height);
                click(&ui, "Confirm remove all manual profiles");
                assert_eq!(cleared_manual.get(), 1);
                ui.hide().unwrap();
            }
        }
    }
}
