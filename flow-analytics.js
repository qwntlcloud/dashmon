function summarizeSourceAsns(rows,lookup){
  const grouped=new Map();
  for(const row of rows){
    const record=lookup&&row.src?lookup.get(row.src):null;
    const exportedAsn=Number(row.src_as)||0;
    const databaseAsn=record?Number(record.autonomous_system_number)||0:0;
    const asn=exportedAsn>0?exportedAsn:databaseAsn;
    if(!asn)continue;
    const provider=databaseAsn===asn&&record?String(record.autonomous_system_organization||''):'';
    const entry=grouped.get(asn)||{asn,provider:'',bytes:0,flows:0};
    entry.provider=entry.provider||provider;
    entry.bytes+=Number(row.bytes)||0;
    entry.flows+=Number(row.flows)||0;
    grouped.set(asn,entry);
  }
  return[...grouped.values()]
    .map(entry=>({...entry,label:`AS ${entry.asn}${entry.provider?' · '+entry.provider:''}`}))
    .sort((a,b)=>b.bytes-a.bytes);
}

module.exports={summarizeSourceAsns};
