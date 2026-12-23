use phoenix_hook::x86;
fn main()->Result<(),String>{
    let path=std::env::args().nth(1).ok_or("expected Discord.exe")?;
    let bytes=std::fs::read(&path).map_err(|e|e.to_string())?;
    let binary=phoenix_sigs::file::BinaryFile::parse(&path,&bytes).map_err(|e|e.to_string())?;
    let image=binary.image();
    if std::env::args().any(|arg|arg=="--copies") {
        let mut candidates=std::collections::BTreeSet::new();
        for size in [0x2b00u32,0x2b08,0x2b10] {
            for site in image.find_bytes(&size.to_le_bytes()) {if let Some(bounds)=image.function_bounds(site){if bounds.1-bounds.0<0x30000{candidates.insert(bounds);}}}
        }
        for (start,end) in candidates {
            let lines=x86::disasm(image.read(start,end-start).ok_or("copy body")?,start,usize::MAX);
            if !(0x14b600000..0x14ba00000).contains(&start){continue;}
            for (index,line) in lines.iter().enumerate(){if line.text.starts_with("mov r8d,2B0") || line.text.starts_with("mov ecx,2B0"){
                println!("copy candidate {start:#x}..{end:#x}"); for line in &lines[index.saturating_sub(4)..(index+5).min(lines.len())]{println!("{:#x} {}",line.addr,line.text);}
            }}
        }
        return Ok(());
    }
    let mut functions=std::collections::BTreeSet::new();
    for offset in 0x2ae8u32..=0x2af4 {
        for site in image.find_bytes(&offset.to_le_bytes()) {
            if let Some(bounds)=image.function_bounds(site){if bounds.1-bounds.0<=0x40000{functions.insert(bounds);}}
        }
    }
    for (start,end) in functions {
        let lines=x86::disasm(image.read(start,end-start).ok_or("function bytes")?,start,usize::MAX);
        for (index,line) in lines.iter().enumerate(){
            if !(0x2ae8..=0x2af4).any(|offset|line.text.contains(&format!("+{offset:X}h]"))) || line.text.contains("[rbp+") || line.text.contains("[rsp+"){continue;}
            println!("candidate {start:#x}..{end:#x}");
            for line in &lines[index.saturating_sub(4)..(index+5).min(lines.len())]{println!("{:#x} {}",line.addr,line.text);}
        }
    }
    Ok(())
}
