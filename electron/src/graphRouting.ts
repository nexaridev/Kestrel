/** Orthogonal visibility-grid routing. Blocks are hard obstacles; prior wires are soft obstacles. */
export type Point={x:number;y:number};
export type Rect={id:string;x:number;y:number;width:number;height:number};
export type Wire={id:string;source:string;target:string;kind:string};
const between=(a:number,b:number,v:number)=>v>Math.min(a,b)+.01&&v<Math.max(a,b)-.01;
export function hits(a:Point,b:Point,r:Rect,pad=0){
 return a.x===b.x?a.x>r.x-pad+.01&&a.x<r.x+r.width+pad-.01&&Math.max(a.y,b.y)>r.y-pad+.01&&Math.min(a.y,b.y)<r.y+r.height+pad-.01:a.y>r.y-pad+.01&&a.y<r.y+r.height+pad-.01&&Math.max(a.x,b.x)>r.x-pad+.01&&Math.min(a.x,b.x)<r.x+r.width+pad-.01;
}
const simplify=(points:Point[])=>points.filter((p,i)=>!i||i===points.length-1||!((points[i-1].x===p.x&&p.x===points[i+1].x)||(points[i-1].y===p.y&&p.y===points[i+1].y)));
class Heap{
 a:Array<{key:number;cost:number}>=[];
 push(key:number,cost:number){const a=this.a;a.push({key,cost});let i=a.length-1;while(i){const p=(i-1)>>1;if(a[p].cost<=cost)break;[a[p],a[i]]=[a[i],a[p]];i=p;}}
 pop(){const a=this.a,first=a[0],last=a.pop()!;if(a.length){a[0]=last;let i=0;while(true){let n=i,l=i*2+1,r=l+1;if(l<a.length&&a[l].cost<a[n].cost)n=l;if(r<a.length&&a[r].cost<a[n].cost)n=r;if(n===i)break;[a[i],a[n]]=[a[n],a[i]];i=n;}}return first;}
}
export function routeWires(rects:Rect[],wires:Wire[],horizontal=false):Array<Wire & {points:Point[];unrouted:boolean}>{
 // Swap axes to use the same deterministic top-to-bottom router for LR layouts.
 if(horizontal){const rotated=rects.map(r=>({...r,x:r.y,y:r.x,width:r.height,height:r.width}));const result=routeWires(rotated,wires,false);return result.map(r=>({...r,points:r.points.map(p=>({x:p.y,y:p.x}))}));}
 const byId=new Map(rects.map(r=>[r.id,r]));
 const outgoing=new Map<string,Wire[]>(),incoming=new Map<string,Wire[]>();
 for(const w of wires){outgoing.set(w.source,[...(outgoing.get(w.source)||[]),w]);incoming.set(w.target,[...(incoming.get(w.target)||[]),w]);}
 const prepared=wires.filter(w=>byId.has(w.source)&&byId.has(w.target)).map(w=>{
  const s=byId.get(w.source)!,t=byId.get(w.target)!,out=outgoing.get(w.source)!,into=incoming.get(w.target)!;
  return {...w,start:{x:s.x+s.width*(out.indexOf(w)+1)/(out.length+1),y:s.y+s.height},end:{x:t.x+t.width*(into.indexOf(w)+1)/(into.length+1),y:t.y}};
 });
 if(!rects.length)return [];
 const minX=Math.min(...rects.map(r=>r.x)),maxX=Math.max(...rects.map(r=>r.x+r.width));
 const minY=Math.min(...rects.map(r=>r.y)),maxY=Math.max(...rects.map(r=>r.y+r.height));
 const xs=new Set<number>([minX-70,maxX+70]),ys=new Set<number>([minY-50,maxY+50]);
 for(const r of rects){xs.add(r.x-24);xs.add(r.x+r.width+24);ys.add(r.y-24);ys.add(r.y+r.height+24);}
 for(const w of prepared){xs.add(w.start.x);xs.add(w.end.x);ys.add(w.start.y+18);ys.add(w.end.y-18);}
 // Dedicated outside lanes help exception transfers and back edges avoid normal paths.
 for(let n=0;n<prepared.length;n++){xs.add(minX-50-n*13);xs.add(maxX+50+n*13);}
 const X=[...xs].sort((a,b)=>a-b),Y=[...ys].sort((a,b)=>a-b),nx=X.length;
 const occupied:Array<[Point,Point]>=[];
 const point=(n:number)=>({x:X[n%nx],y:Y[Math.floor(n/nx)]});
 const safeCache=new Map<string,boolean>();
 const safe=(a:Point,b:Point)=>{const key=`${a.x},${a.y}:${b.x},${b.y}`;if(!safeCache.has(key))safeCache.set(key,!rects.some(r=>hits(a,b,r,12)));return safeCache.get(key)!;};
 function cost(a:Point,b:Point){let extra=0;for(const [c,d] of occupied){if(a.x===b.x&&c.x===d.x&&a.x===c.x&&Math.min(Math.max(a.y,b.y),Math.max(c.y,d.y))>Math.max(Math.min(a.y,b.y),Math.min(c.y,d.y)))extra+=1200;else if(a.y===b.y&&c.y===d.y&&a.y===c.y&&Math.min(Math.max(a.x,b.x),Math.max(c.x,d.x))>Math.max(Math.min(a.x,b.x),Math.min(c.x,d.x)))extra+=1200;else if(a.x===b.x&&c.y===d.y&&between(c.x,d.x,a.x)&&between(a.y,b.y,c.y)||a.y===b.y&&c.x===d.x&&between(a.x,b.x,c.x)&&between(c.y,d.y,a.y))extra+=320;}return Math.abs(a.x-b.x)+Math.abs(a.y-b.y)+extra;}
 const results=[];
 for(const w of [...prepared].sort((a,b)=>Number(a.kind==='exception')-Number(b.kind==='exception'))){
  const start={x:w.start.x,y:w.start.y+18},end={x:w.end.x,y:w.end.y-18};
  const from=Y.indexOf(start.y)*nx+X.indexOf(start.x),to=Y.indexOf(end.y)*nx+X.indexOf(end.x);
  const heap=new Heap(),dist=new Map<number,number>(),prev=new Map<number,number>();
  const initial=from*3;dist.set(initial,0);heap.push(initial,0);let found=-1;
  // State includes incoming orientation, so the shortest path favors fewer bends.
  let visits=0;
  while(heap.a.length&&visits++<50000){const {key}=heap.pop();const n=Math.floor(key/3),orientation=key%3,g=dist.get(key)!;if(n===to){found=key;break;}
   const x=n%nx,y=Math.floor(n/nx);const candidates=[[x-1,y,1],[x+1,y,1],[x,y-1,2],[x,y+1,2]];
   for(const [xx,yy,dir] of candidates){if(xx<0||yy<0||xx>=nx||yy>=Y.length)continue;const m=yy*nx+xx,a=point(n),b=point(m);if(!safe(a,b))continue;const next=m*3+dir,score=g+cost(a,b)+(orientation&&orientation!==dir?35:0);if(score>=(dist.get(next)??Infinity))continue;dist.set(next,score);prev.set(next,key);heap.push(next,score+Math.abs(b.x-end.x)+Math.abs(b.y-end.y));}
  }
  if(found<0){results.push({...w,points:[],unrouted:true});continue;}
  const points:Point[]=[];let cursor:number|undefined=found;while(cursor!==undefined){points.push(point(Math.floor(cursor/3)));cursor=prev.get(cursor);}points.reverse();
  const full=simplify([w.start,...points,w.end]);for(let i=1;i<full.length;i++)occupied.push([full[i-1],full[i]]);
  results.push({...w,points:full,unrouted:false});
 }
 return results;
}
export function wirePath(points:Point[]){return points.map((p,i)=>`${i?'L':'M'} ${p.x} ${p.y}`).join(' ');}
