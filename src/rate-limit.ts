// Fixed-window counters. blocked() only reads and hit() counts one event, so
// callers can decide after the fact which bucket a request belongs to.
// With blockMs, reaching max starts a block of that length.
export function createRateLimiter(max:number,windowMs:number,options:{blockMs?:number;now?:()=>number}={}){
 const now=options.now??Date.now;
 const buckets=new Map<string,{reset:number;count:number}>();
 function blocked(key:string){
  const time=now(),bucket=buckets.get(key);
  if(!bucket||time>=bucket.reset||bucket.count<max)return 0;
  return Math.max(1,Math.ceil((bucket.reset-time)/1000));
 }
 function hit(key:string){
  const time=now();
  let bucket=buckets.get(key);
  if(!bucket||time>=bucket.reset){
   bucket={reset:time+windowMs,count:0};
   buckets.set(key,bucket);
   if(buckets.size>10_000)for(const [name,value] of buckets)if(time>=value.reset)buckets.delete(name);
  }
  bucket.count++;
  if(options.blockMs&&bucket.count===max)bucket.reset=time+options.blockMs;
  return bucket.count===max;
 }
 // Check and count in one step: max calls pass, the next one is refused.
 function take(key:string){
  const retryAfter=blocked(key);
  if(retryAfter)return {ok:false as const,retryAfter};
  hit(key);
  return {ok:true as const,retryAfter:0};
 }
 // Events left before the limit in the current window.
 function remaining(key:string){
  const bucket=buckets.get(key);
  return !bucket||now()>=bucket.reset?max:Math.max(0,max-bucket.count);
 }
 return {blocked,hit,take,remaining};
}
