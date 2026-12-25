//! What the machine has, for the limits of an interface with several sessions. Where it cannot be
//! asked the answer is `None`, and the limit that needs it does not apply.

/// The memory of the machine in bytes.
pub fn memory() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        let line = text.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
        line.split_whitespace().next()?.parse::<u64>().ok().map(|kb| kb * 1024)
    }
    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/sysctl").args(["-n", "hw.memsize"]).output().ok()?;
        String::from_utf8_lossy(&out.stdout).trim().parse().ok()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// The resident memory in bytes of each process group of `groups`, in their order. A program that
/// chennai starts leads a group of its own, with all that it starts itself.
pub fn resident(groups: &[u32]) -> Option<Vec<u64>> {
    if groups.is_empty() || !cfg!(unix) {
        return None;
    }
    let out = std::process::Command::new("/bin/ps").args(["-A", "-o", "pgid=", "-o", "rss="]).output().ok()?;
    Some(sum(&String::from_utf8_lossy(&out.stdout), groups))
}

fn sum(listed: &str, groups: &[u32]) -> Vec<u64> {
    let mut sums = vec![0; groups.len()];
    for line in listed.lines() {
        let mut words = line.split_whitespace().map(str::parse::<u64>);
        if let (Some(Ok(group)), Some(Ok(kb))) = (words.next(), words.next())
            && let Some(at) = groups.iter().position(|g| u64::from(*g) == group)
        {
            sums[at] += kb * 1024;
        }
    }
    sums
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_of_a_program_is_that_of_its_whole_group() {
        assert_eq!(sum("  7  100\n  8  50\n  7   1\nbad line\n", &[7, 9]), [101 * 1024, 0]);
    }
}
