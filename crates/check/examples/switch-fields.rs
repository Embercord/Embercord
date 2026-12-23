//! Public executable field metadata inspection only. No hooks or process access.
use phoenix_sigs::{file::BinaryFile,desktop};
use phoenix_hook::x86::{self,Abi};
use std::collections::BTreeSet;
fn main()->Result<(),String>{
    let path=std::env::args().nth(1).ok_or("expected executable path")?;
    let bytes=std::fs::read(&path).map_err(|e|e.to_string())?;
    let binary=BinaryFile::parse(&path,&bytes).map_err(|e|e.to_string())?;
    let image=binary.image();
    let gpui=desktop::gpui(image)?;
    let layout=desktop::gpui_layouts(image,&gpui)?;
    println!("Switch new {:#x}, into Div {:#x}, layout {:x?}",gpui.switch_new,gpui.switch_into_div,layout.switch);
    if let Some(raw)=std::env::args().nth(2).and_then(|arg|arg.strip_prefix("--debug=").map(str::to_owned)) {
        let start=usize::from_str_radix(&raw,16).map_err(|e|e.to_string())?;
        let (start,end)=image.function_bounds(start).ok_or("debug bounds")?;
        for field in x86::debug_fields(Abi::of(image),image.read(start,end-start).ok_or("debug code")?,start) {
            println!("{}: {:#x}",String::from_utf8_lossy(image.read(field.name,field.name_len).unwrap_or_default()),field.offset);
        }
        return Ok(())
    }
    if std::env::args().nth(2).as_deref()==Some("--candidate-reads") {
        let functions=image.find_bytes(&0x241u32.to_le_bytes()).into_iter().filter_map(|site|image.function_bounds(site)).collect::<BTreeSet<_>>();
        for (start,end) in functions {
            if end-start>0x20000 {continue}
            let lines=x86::disasm(image.read(start,end-start).ok_or("candidate body")?,start,usize::MAX);
            if ["+240h]","+241h]","+242h]"].iter().all(|part|lines.iter().any(|line|line.text.contains(part)&&!line.text.contains("[rbp+")&&!line.text.contains("[rsp+"))) {
                println!("CANDIDATE {start:#x}, {} bytes",end-start);
                for line in lines {if ["+240h]","+241h]","+242h]"].iter().any(|part|line.text.contains(part)){println!("{:#x}: {}",line.addr,line.text)}}
            }
        }
        return Ok(())
    }
    let mut functions=BTreeSet::new();
    let markers=image.find_bytes(b"Switch").into_iter().collect::<BTreeSet<_>>();
    if let (Some(first),Some(last))=(markers.first(),markers.last()) {
        functions.extend(image.rip_refs(*first..last+1).into_iter().filter(|(_,target)|markers.contains(target)).filter_map(|(site,_)|image.function_bounds(site).map(|(start,_)|start)));
    }
    for start in functions {
        let (_,end)=image.function_bounds(start).ok_or("bounds")?;
        let fields=x86::debug_fields(Abi::of(image),image.read(start,end-start).ok_or("body")?,start);
        let names=fields.iter().map(|field|String::from_utf8_lossy(image.read(field.name,field.name_len).unwrap_or_default())).collect::<Vec<_>>();
        if names.iter().any(|name|name=="disabled") && names.iter().any(|name|name=="label") {
            println!("Switch formatter {start:#x}");
            for (field,name) in fields.iter().zip(names){println!("{name}: {:#x}, vtable {:x?}",field.offset,field.vtable)}
        }
    }
    Ok(())
}
