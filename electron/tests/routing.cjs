const assert=require('node:assert/strict');
const {routeWires,hits}=require('../src/graphRouting.ts');
const rects=Array.from({length:12},(_,i)=>({id:String(i),x:(i%3)*390,y:Math.floor(i/3)*220,width:250,height:110}));
const wires=[];for(let i=0;i<11;i++)wires.push({id:String(i),source:String(i),target:String(i+1),kind:'fallthrough'});
wires.push({id:'exception',source:'0',target:'10',kind:'exception'},{id:'back',source:'11',target:'2',kind:'jump'},{id:'self',source:'5',target:'5',kind:'jump'});
for(const horizontal of [false,true]){
 const routes=routeWires(rects,wires,horizontal);assert.equal(routes.length,wires.length);
 for(const wire of routes){assert.equal(wire.unrouted,false,wire.id);for(let i=1;i<wire.points.length;i++){const a=wire.points[i-1],b=wire.points[i];assert.ok(a.x===b.x||a.y===b.y);for(const rect of rects)assert.equal(hits(a,b,rect),false,`${wire.id} crosses ${rect.id}`);}}
}
console.log('PASS: orthogonal branch, exception, back-edge and self-loop routes avoid every block in TB and LR layouts.');
