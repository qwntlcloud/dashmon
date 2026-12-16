const test=require('node:test');
const assert=require('node:assert/strict');
const {summarizeSourceAsns}=require('../flow-analytics');

test('groups exported and locally resolved source ASNs with provider names',()=>{
  const lookup={get:ip=>ip==='198.51.100.1'?{
    autonomous_system_number:64500,
    autonomous_system_organization:'Example Network'
  }:null};
  const result=summarizeSourceAsns([
    {src:'198.51.100.1',src_as:null,bytes:1200,flows:2},
    {src:'203.0.113.8',src_as:64500,bytes:800,flows:1}
  ],lookup);

  assert.deepEqual(result,[{
    asn:64500,
    provider:'Example Network',
    bytes:2000,
    flows:3,
    label:'AS 64500 · Example Network'
  }]);
});

test('keeps exported ASN without mismatched provider and omits unresolved sources',()=>{
  const lookup={get:()=>({autonomous_system_number:64501,autonomous_system_organization:'Other Network'})};
  const result=summarizeSourceAsns([
    {src:'192.0.2.1',src_as:64500,bytes:500,flows:1},
    {src:'192.0.2.2',src_as:null,bytes:300,flows:1}
  ],lookup);

  assert.deepEqual(result.map(x=>[x.asn,x.provider,x.bytes]),[
    [64500,'',500],
    [64501,'Other Network',300]
  ]);
});
