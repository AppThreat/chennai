//! Reads the list of files of a package.

/// A file with its folder.
#[derive(Debug)]
pub struct Entry {
    pub folder: String,
    pub name: String,
}

struct Reader<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self.at.checked_add(n).filter(|end| *end <= self.data.len()).ok_or("the data ends early")?;
        let bytes = &self.data[self.at..end];
        self.at = end;
        Ok(bytes)
    }

    fn number(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn text(&mut self) -> Result<String, String> {
        let n = self.take(1)?[0] as usize;
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
}

/// The files that are listed in `data`.
pub fn parse_files(data: &[u8]) -> Result<Vec<Entry>, String> {
    let mut r = Reader { data, at: 0 };
    if r.take(4)? != b"PKG1" {
        return Err("not a package list".into());
    }
    let (count, mut page) = (r.number()?, r.number()?);
    if count as usize > data.len() - r.at {
        return Err("the data ends early".into());
    }
    let mut folders = vec![String::from("."); count as usize];
    for folder in folders.iter_mut() {
        *folder = r.text()?;
    }
    let mut entries = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while page != 0 {
        if !seen.insert(page) {
            return Err("the pages go in a circle".into());
        }
        r.at = page as usize;
        let next = r.number()?;
        let left = u16::from_le_bytes(r.take(2)?.try_into().unwrap());
        for _ in 0..left {
            let kind = r.take(1)?[0];
            let index = r.number()? as i32;
            let name = r.text()?;
            if kind != 1 {
                return Err(format!("an entry has the unknown type {kind}"));
            }
            if index < 0 || index >= folders.len() as i32 {
                return Err(format!("there is no folder {index}"));
            }
            entries.push(Entry { folder: folders[index as usize].clone(), name });
        }
        page = next;
    }
    Ok(entries)
}
