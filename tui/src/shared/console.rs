//! The console of Windows, for a program with a window of its own.

/// Write to the console of the program that started this one, when that has one. A program that
/// is built without a console gets none by itself, so `--help` and errors would be lost.
pub fn attach_to_parent() {
    #[cfg(windows)]
    // SAFETY: the call takes a number and changes only which console the process has. It fails when
    // there is none to take, which leaves things as they are.
    unsafe {
        windows_sys::Win32::System::Console::AttachConsole(windows_sys::Win32::System::Console::ATTACH_PARENT_PROCESS);
    }
}

/// The flags of a program that Windows starts: without a console of its own when this process has
/// none, because a window for it would open otherwise.
#[cfg(windows)]
pub fn window_flags() -> u32 {
    // SAFETY: the call takes nothing and gives a number, zero without a console.
    let without = unsafe { windows_sys::Win32::System::Console::GetConsoleCP() } == 0;
    if without { windows_sys::Win32::System::Threading::CREATE_NO_WINDOW } else { 0 }
}

/// Keep `command` from opening a console window. For one whose flags are not set elsewhere.
pub fn without_window(command: &mut std::process::Command) {
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(command, window_flags());
    #[cfg(not(windows))]
    let _ = command;
}
