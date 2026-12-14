import {routeWires} from './graphRouting';
self.onmessage=event=>{try{const {rects,wires,horizontal}=event.data;self.postMessage({routes:routeWires(rects,wires,horizontal)});}catch(error){self.postMessage({error:String(error)});}};
