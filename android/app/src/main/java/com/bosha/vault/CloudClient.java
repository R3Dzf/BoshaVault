package com.bosha.vault;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;
import org.json.*;

final class CloudClient implements AutoCloseable {
    static final Object GATE=new Object();
    static final String URL="https://ghmbcfqiomggoxgwghjs.supabase.co/";
    static final String PUBLIC_KEY="sb_publishable__Kb9CeN7Bcx3lxz4VDL1hQ_27hJVAee";
    interface Guard {void check()throws Exception;}
    private final Guard guard;
    private final String appVersion;
    private volatile HttpsURLConnection connection;
    private volatile boolean cancelled;
    private volatile boolean persistingRefresh;
    volatile int lastAccountVaultSlotCount=1;
    final CloudAuth auth;
    CloudClient(Guard guard){this(guard,"unknown");}
    CloudClient(Guard guard,String appVersion){this.guard=guard;this.appVersion=appVersion==null||appVersion.trim().isEmpty()?"unknown":appVersion;auth=new CloudAuth((method,path,body,access)->request(method,path,body,access,method.equals("POST")&&path.equals("auth/v1/factors")?524288:65536));}
    private void check()throws Exception{if(persistingRefresh)return;if(cancelled)throw new IOException("Cloud operation cancelled.");guard.check();}
    private byte[] request(String method,String path,JSONObject body,String access,int limit)throws Exception{
        return request(method,path,body,access,limit,false);
    }
    private byte[] request(String method,String path,JSONObject body,String access,int limit,boolean allowNotFound)throws Exception{
        check();HttpsURLConnection conn=(HttpsURLConnection)new URL(URL+path).openConnection();connection=conn;
        conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(15000);conn.setReadTimeout(30000);
        try{conn.setRequestMethod(method);}
        catch(ProtocolException unsupported){
            conn.disconnect();connection=null;
            if("PATCH".equals(method))return patchOverTls(path,body,access,limit);
            throw unsupported;
        }
        conn.setRequestProperty("apikey",PUBLIC_KEY);
        if(access!=null)conn.setRequestProperty("Authorization","Bearer "+access);
        byte[] payload=null;
        try{
            if(body!=null){
                conn.setDoOutput(true);conn.setRequestProperty("Content-Type","application/json");
                boolean returnRep=path.startsWith("rest/v1/rpc/lockvyn_pairing_")||path.startsWith("rest/v1/device_pairing_sessions");
                conn.setRequestProperty("Prefer",returnRep?"return=representation":"resolution=merge-duplicates,return=minimal");
                payload=body.toString().getBytes(StandardCharsets.UTF_8);conn.setFixedLengthStreamingMode(payload.length);
                try(OutputStream out=conn.getOutputStream()){out.write(payload);}
            }
            int status=conn.getResponseCode();check();
            if(allowNotFound&&status==404)return null;
            if(status<200||status>=300){String code=errorCode(conn);throw new Exception(CloudAuth.error(status,path,code));}
            if(conn.getContentLengthLong()>limit)throw new Exception("Cloud response exceeds its size limit.");
            try(InputStream in=conn.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] chunk=new byte[8192];int read;try{while((read=in.read(chunk))!=-1){check();if(out.size()+read>limit)throw new Exception("Cloud response exceeds its size limit.");out.write(chunk,0,read);}return out.toByteArray();}finally{Arrays.fill(chunk,(byte)0);}
            }
        }finally{if(payload!=null)Arrays.fill(payload,(byte)0);conn.disconnect();connection=null;}
    }
    private boolean isSyncSuspended(CloudAuth.Session session)throws Exception{
        byte[] response=request("POST","rest/v1/rpc/lockvyn_cloud_sync_status",new JSONObject(),session.access,8192,true);
        if(response==null)return false; // Optional Phase 05 RPC not deployed yet; allow sync.
        try{
            JSONObject syncStatus=StrictJson.object(new String(response,StandardCharsets.UTF_8));
            if(!(syncStatus.opt("suspended") instanceof Boolean))throw new Exception("Cloud returned invalid sync status.");
            return syncStatus.getBoolean("suspended");
        }finally{Arrays.fill(response,(byte)0);}
    }
    /** Fallback HTTP/1.1 PATCH over verified system TLS if a runtime's HttpURLConnection rejects PATCH. */
    private byte[] patchOverTls(String path,JSONObject body,String access,int limit)throws Exception{
        check();
        URL target=new URL(URL+path);
        String host=target.getHost();
        int port=target.getPort()>0?target.getPort():443;
        byte[] payload=body==null?new byte[0]:body.toString().getBytes(StandardCharsets.UTF_8);
        javax.net.ssl.SSLSocket socket=null;
        try{
            javax.net.ssl.SSLSocketFactory factory=(javax.net.ssl.SSLSocketFactory)javax.net.ssl.SSLSocketFactory.getDefault();
            socket=(javax.net.ssl.SSLSocket)factory.createSocket();
            socket.connect(new InetSocketAddress(host,port),15000);
            socket.setSoTimeout(30000);
            javax.net.ssl.SSLParameters params=socket.getSSLParameters();
            params.setServerNames(Collections.singletonList(new javax.net.ssl.SNIHostName(host)));
            socket.setSSLParameters(params);
            socket.startHandshake();
            if(!HttpsURLConnection.getDefaultHostnameVerifier().verify(host,socket.getSession()))
                throw new IOException("TLS hostname verification failed.");
            StringBuilder headers=new StringBuilder();
            headers.append("PATCH /").append(path).append(" HTTP/1.1\r\n")
                .append("Host: ").append(host).append("\r\n")
                .append("apikey: ").append(PUBLIC_KEY).append("\r\n")
                .append("Content-Type: application/json\r\n")
                .append("Prefer: return=representation\r\n")
                .append("Accept-Encoding: identity\r\n")
                .append("Connection: close\r\n")
                .append("Content-Length: ").append(payload.length).append("\r\n");
            if(access!=null)headers.append("Authorization: Bearer ").append(access).append("\r\n");
            headers.append("\r\n");
            OutputStream out=socket.getOutputStream();
            out.write(headers.toString().getBytes(StandardCharsets.US_ASCII));
            out.write(payload);out.flush();
            BufferedInputStream in=new BufferedInputStream(socket.getInputStream());
            String statusLine=readHeaderLine(in);
            if(statusLine==null||!statusLine.startsWith("HTTP/1."))throw new IOException("Invalid HTTP response.");
            String[] parts=statusLine.split(" ");
            if(parts.length<2)throw new IOException("Invalid HTTP status.");
            int status=Integer.parseInt(parts[1]);
            boolean chunked=false;int contentLen=-1;
            String line;
            while((line=readHeaderLine(in))!=null&&!line.isEmpty()){
                int colon=line.indexOf(':');if(colon<=0)continue;
                String name=line.substring(0,colon).trim().toLowerCase(Locale.ROOT);
                String val=line.substring(colon+1).trim().toLowerCase(Locale.ROOT);
                if(name.equals("transfer-encoding")&&val.contains("chunked"))chunked=true;
                if(name.equals("content-length"))contentLen=Integer.parseInt(val);
            }
            if(contentLen>limit)throw new Exception("Cloud response exceeds its size limit.");
            byte[] responseBytes=chunked?readChunked(in,limit):readFixed(in,contentLen,limit);
            if(status<200||status>=300){
                String code="";
                try{JSONObject err=StrictJson.object(new String(responseBytes,StandardCharsets.UTF_8));code=err.optString("error_code",err.optString("code",""));}catch(Exception ignored){}
                Arrays.fill(responseBytes,(byte)0);
                throw new Exception(CloudAuth.error(status,path,code));
            }
            return responseBytes;
        }finally{
            Arrays.fill(payload,(byte)0);
            if(socket!=null)try{socket.close();}catch(Exception ignored){}
        }
    }
    private static String readHeaderLine(InputStream in)throws IOException{
        ByteArrayOutputStream buf=new ByteArrayOutputStream();int prev=0,b;
        while((b=in.read())!=-1){
            if(b=='\n'&&prev=='\r')return new String(buf.toByteArray(),0,Math.max(0,buf.size()-1),StandardCharsets.US_ASCII);
            if(buf.size()>4096)throw new IOException("Header line too long.");
            buf.write(b);prev=b;
        }
        return buf.size()==0?null:new String(buf.toByteArray(),StandardCharsets.US_ASCII);
    }
    private static byte[] readFixed(InputStream in,int contentLen,int limit)throws Exception{
        ByteArrayOutputStream out=new ByteArrayOutputStream();byte[] chunk=new byte[4096];int read;
        try{
            while((read=in.read(chunk))!=-1){
                if(out.size()+read>limit)throw new Exception("Cloud response exceeds its size limit.");
                out.write(chunk,0,read);
                if(contentLen>=0&&out.size()>=contentLen)break;
            }
            return out.toByteArray();
        }finally{Arrays.fill(chunk,(byte)0);}
    }
    private static byte[] readChunked(InputStream in,int limit)throws Exception{
        ByteArrayOutputStream out=new ByteArrayOutputStream();
        while(true){
            String lenLine=readHeaderLine(in);if(lenLine==null)break;
            int semi=lenLine.indexOf(';');if(semi>=0)lenLine=lenLine.substring(0,semi);
            int size=Integer.parseInt(lenLine.trim(),16);if(size==0)break;
            if(size<0||out.size()+size>limit)throw new Exception("Cloud response exceeds its size limit.");
            byte[] part=new byte[size];int off=0;
            try{
                while(off<size){int n=in.read(part,off,size-off);if(n<0)throw new IOException("Unexpected EOF.");off+=n;}
                out.write(part);
            }finally{Arrays.fill(part,(byte)0);}
            readHeaderLine(in);
        }
        return out.toByteArray();
    }
    private static String errorCode(HttpsURLConnection conn){
        byte[] bytes=null;try(InputStream in=conn.getErrorStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
            if(in==null)return "";byte[] chunk=new byte[1024];int n;try{while((n=in.read(chunk))!=-1){if(out.size()+n>65536)return "";out.write(chunk,0,n);}bytes=out.toByteArray();JSONObject error=StrictJson.object(new String(bytes,StandardCharsets.UTF_8));return error.optString("error_code",error.optString("code",""));}finally{Arrays.fill(chunk,(byte)0);}
        }catch(Exception ignored){return "";}finally{if(bytes!=null)Arrays.fill(bytes,(byte)0);}
    }

    boolean analyticsConsent(CloudAuth.Session session)throws Exception{
        byte[] response=request("POST","rest/v1/rpc/lockvyn_analytics_consent_status",new JSONObject(),session.access,1024);
        try{return new String(response,StandardCharsets.UTF_8).trim().equals("true");}
        finally{Arrays.fill(response,(byte)0);}
    }
    boolean setAnalyticsConsent(CloudAuth.Session session,boolean enabled)throws Exception{
        byte[] response=request("POST","rest/v1/rpc/lockvyn_analytics_set_consent",
            new JSONObject().put("p_enabled",enabled),session.access,1024);
        try{return new String(response,StandardCharsets.UTF_8).trim().equals("true");}
        finally{Arrays.fill(response,(byte)0);}
    }
    void recordAnalyticsEvent(CloudAuth.Session session,String event,String outcome,String bucket)throws Exception{
        if(!event.equals("app_active")&&!event.equals("sync_result"))throw new Exception("Invalid analytics event.");
        if(event.equals("sync_result")&&(!("success".equals(outcome)||"failure".equals(outcome))||
            !("none".equals(bucket)||"lt_1mib".equals(bucket)||"1_10mib".equals(bucket)||"gt_10mib".equals(bucket))))
            throw new Exception("Invalid analytics event.");
        JSONObject payload=new JSONObject().put("p_event",event).put("p_platform","android")
            .put("p_app_version",appVersion);
        if(outcome!=null)payload.put("p_outcome",outcome);
        if(bucket!=null)payload.put("p_resource_bucket",bucket);
        byte[] response=request("POST","rest/v1/rpc/lockvyn_analytics_record_event",payload,session.access,1024);
        try{if(!new String(response,StandardCharsets.UTF_8).trim().equals("true"))throw new Exception("Analytics event was not accepted.");}
        finally{Arrays.fill(response,(byte)0);}
    }
    private static String resourceBucket(long bytes){
        return bytes<=0?"none":bytes<=1048576L?"lt_1mib":bytes<=10485760L?"1_10mib":"gt_10mib";
    }
    byte[] supportTickets(JSONObject payload,String access)throws Exception{return request("POST","functions/v1/lockvyn-admin/tickets",payload,access,65536);}
    void resendConfirmation(String email)throws Exception{auth.resendConfirmation(email);}
    CloudAuth.Session signIn(String email,String password)throws Exception{return auth.signIn(email,password);}
    void signUp(String email,String password)throws Exception{auth.signUp(email,password);}
    CloudAuth.Session refresh(JSONObject profile,CloudSettingsStore store)throws Exception{
        synchronized(GATE){check();JSONObject latest=store.load(profile.getString("vaultId"));if(latest==null)throw new Exception("Cloud is disconnected on this device.");
            persistingRefresh=true;
            try{CloudAuth.Session signedIn=auth.refresh(latest.getString("refreshToken"));
                profile.put("refreshToken",signedIn.refresh);latest.put("refreshToken",signedIn.refresh);store.save(latest);return signedIn;}
            finally{persistingRefresh=false;CloudSettingsStore.clear(latest);if(cancelled){HttpsURLConnection conn=connection;if(conn!=null)conn.disconnect();}}
        }
    }
    void saveSession(CloudAuth.Session session,JSONObject profile,CloudSettingsStore store)throws Exception{
        synchronized(GATE){if(!session.owner.equals(profile.getString("ownerId")))throw new Exception("Cloud account changed. Reconnect this device.");
            JSONObject latest=store.load(profile.getString("vaultId"));if(latest==null)throw new Exception("Cloud is disconnected on this device.");
            profile.put("refreshToken",session.refresh);latest.put("refreshToken",session.refresh);store.save(latest);CloudSettingsStore.clear(latest);}
    }
    int sync(VaultEngine engine,JSONObject profile,CloudSettingsStore store,CloudAuth.Session signedIn)throws Exception{
        return syncAutomatic(engine,null,profile,store,signedIn);
    }
    int syncAutomatic(VaultEngine engine,File vault,JSONObject profile,CloudSettingsStore store,CloudAuth.Session session)throws Exception{
        synchronized(GATE){
            check();if(!session.owner.equals(profile.getString("ownerId")))throw new Exception("Cloud account changed.");
            JSONObject latest=store.load(profile.getString("vaultId"));if(latest==null)throw new Exception("Cloud is disconnected on this device.");
            // Keep a token rotated by another foreground action before writing checkpoints.
            profile.put("refreshToken",latest.getString("refreshToken"));
            for(String field:new String[]{"lastUploadedHash","lastOuterHash","downloadedStamp","mergedStamp","keyEpoch","autoSync","deviceInventoryConsent","deviceInventoryPlatform","deviceInventoryOsVersion","deviceInventoryAppVersion","deviceInventoryDisplayName","analyticsConsent"})if(latest.has(field))profile.put(field,latest.get(field));
            String slot=profile.getString("vaultSlot"),device=profile.getString("deviceSlot");byte[] local=null,key=null,outer=null,response=null;
            List<byte[]> snapshots=new ArrayList<>();int conflicts=0;boolean changed=false;long transferBytes=0;
            if(profile.optBoolean("analyticsConsent",false)){try{recordAnalyticsEvent(session,"app_active",null,null);}catch(Exception ignored){}}
            try{
                if(isSyncSuspended(session))throw new Exception("Cloud sync is paused. Offline vault data and encrypted cloud snapshots are preserved.");
                local=engine!=null&&engine.isOpen()?engine.export():VaultEngine.read(vault);
                JSONObject env=VaultEngine.parse(local);if(!env.getString("vaultId").equals(profile.getString("vaultId")))throw new Exception("Cloud settings do not match this vault.");
                long epoch=env.getLong("keyEpoch");if(profile.optLong("keyEpoch",0)==0)profile.put("keyEpoch",epoch);
                if(profile.getLong("keyEpoch")!=epoch)throw new Exception("The master passphrase changed. Reconnect cloud after reconciling your devices.");
                key=CloudSnapshot.parseKey(profile.getString("recoveryKey"));
                response=request("GET","rest/v1/opaque_device_snapshots?select=device_slot,ciphertext_sha256&vault_slot=eq."+slot+"&limit=64",null,session.access,65536);
                JSONArray metadata=StrictJson.array(new String(response,StandardCharsets.UTF_8));Arrays.fill(response,(byte)0);response=null;
                TreeMap<String,String> others=new TreeMap<>();String ownDigest="";
                if(metadata.length()>64)throw new Exception("Too many cloud devices.");
                for(int i=0;i<metadata.length();i++){JSONObject row=metadata.getJSONObject(i);String id=row.getString("device_slot"),hash=row.getString("ciphertext_sha256");if(!VaultEngine.id(id)||!hash.matches("[0-9a-f]{64}"))throw new Exception("Invalid cloud metadata.");if(id.equals(device))ownDigest=hash;else if(others.put(id,hash)!=null)throw new Exception("Duplicate cloud device.");}
                String stamp=stamp(others);byte[] cached=store.readPending();boolean missing=!profile.optString("downloadedStamp").equals(profile.optString("mergedStamp"))&&cached==null;
                if(!stamp.equals(profile.optString("downloadedStamp"))||missing){
                    response=request("GET","rest/v1/opaque_device_snapshots?select=device_slot,ciphertext_base64,ciphertext_sha256&vault_slot=eq."+slot+"&limit=64",null,session.access,16000000);
                    JSONArray rows=StrictJson.array(new String(response,StandardCharsets.UTF_8));Arrays.fill(response,(byte)0);response=null;
                    JSONArray pending=new JSONArray();others.clear();if(rows.length()>64)throw new Exception("Too many cloud devices.");
                    for(int i=0;i<rows.length();i++){
                        JSONObject row=rows.getJSONObject(i);String id=row.getString("device_slot"),digest=row.getString("ciphertext_sha256"),encoded=row.getString("ciphertext_base64");
                        if(!VaultEngine.id(id)||!digest.matches("[0-9a-f]{64}")||encoded.length()>2800000)throw new Exception("Invalid cloud backup metadata.");
                        byte[] blob=Base64.getDecoder().decode(encoded);
                        transferBytes=Math.min(67108864L,transferBytes+blob.length);
                        try{if(blob.length>CloudSnapshot.MAX_INNER+29||!hex(VaultEngine.sha(blob)).equals(digest))throw new Exception("Cloud backup checksum failed.");
                            if(!id.equals(device)){if(others.put(id,digest)!=null)throw new Exception("Duplicate cloud device.");byte[] inner=CloudSnapshot.open(blob,key,slot,id);
                                try{JSONObject remote=VaultEngine.parse(inner);if(!remote.getString("vaultId").equals(profile.getString("vaultId"))||remote.getLong("keyEpoch")!=epoch)throw new Exception("A device changed the vault key. Local data is preserved.");}finally{Arrays.fill(inner,(byte)0);}
                                pending.put(new JSONObject().put("deviceSlot",id).put("blob",encoded));}
                        }finally{Arrays.fill(blob,(byte)0);}
                    }
                    byte[] staged=pending.toString().getBytes(StandardCharsets.UTF_8);
                    try{check();store.writePending(staged);profile.put("downloadedStamp",stamp(others));store.save(profile);changed=true;}finally{Arrays.fill(staged,(byte)0);}
                }else if(cached!=null&&!profile.optString("downloadedStamp").equals(profile.optString("mergedStamp"))){
                    JSONArray rows=StrictJson.array(new String(cached,StandardCharsets.UTF_8));if(rows.length()>64)throw new Exception("Too many pending cloud devices.");
                    for(int i=0;i<rows.length();i++){JSONObject row=rows.getJSONObject(i);String id=row.getString("deviceSlot"),encoded=row.getString("blob");if(!VaultEngine.id(id)||encoded.length()>2800000)throw new Exception("Invalid pending cloud data.");byte[] blob=Base64.getDecoder().decode(encoded);
                        try{byte[] inner=CloudSnapshot.open(blob,key,slot,id);JSONObject remote=VaultEngine.parse(inner);if(!remote.getString("vaultId").equals(profile.getString("vaultId"))||remote.getLong("keyEpoch")!=epoch)throw new Exception("A device changed the vault key. Local data is preserved.");snapshots.add(inner);}finally{Arrays.fill(blob,(byte)0);}}
                }
                if(cached!=null)Arrays.fill(cached,(byte)0);
                if(engine!=null&&engine.isOpen()&&!profile.optString("downloadedStamp").equals(profile.optString("mergedStamp"))){
                    if(snapshots.isEmpty()){
                        byte[] staged=store.readPending();if(staged!=null){try{JSONArray rows=StrictJson.array(new String(staged,StandardCharsets.UTF_8));for(int i=0;i<rows.length();i++){JSONObject row=rows.getJSONObject(i);String id=row.getString("deviceSlot");byte[] blob=Base64.getDecoder().decode(row.getString("blob"));try{snapshots.add(CloudSnapshot.open(blob,key,slot,id));}finally{Arrays.fill(blob,(byte)0);}}}finally{Arrays.fill(staged,(byte)0);}}
                    }
                    check();conflicts=engine.mergeCloud(snapshots);Arrays.fill(local,(byte)0);local=engine.export();profile.put("mergedStamp",profile.getString("downloadedStamp"));store.save(profile);store.writePending(null);
                }
                String hash=hex(VaultEngine.sha(local));
                if(!hash.equals(profile.optString("lastUploadedHash"))||ownDigest.isEmpty()||!ownDigest.equals(profile.optString("lastOuterHash"))){
                    outer=CloudSnapshot.seal(local,key,slot,device);String outerHash=hex(VaultEngine.sha(outer));JSONObject body=new JSONObject().put("owner_id",session.owner).put("vault_slot",slot).put("device_slot",device).put("ciphertext_base64",Base64.getEncoder().encodeToString(outer)).put("ciphertext_sha256",outerHash);
                    transferBytes=Math.min(67108864L,transferBytes+outer.length);
                    byte[] reply=request("POST","rest/v1/opaque_device_snapshots?on_conflict=owner_id,vault_slot,device_slot",body,session.access,65536);Arrays.fill(reply,(byte)0);
                    profile.put("lastUploadedHash",hash).put("lastOuterHash",outerHash);changed=true;
                }
                if(profile.optBoolean("deviceInventoryConsent",false)){
                    try{
                        recordSyncOutcome(profile,session,transferBytes,"success",null);
                        profile.put("deviceInventoryState","visible");
                    }catch(Exception inventoryError){
                        profile.put("deviceInventoryState","pending");
                    }
                    changed=true;
                }
                Instant now=Instant.now();String previous=profile.optString("lastSyncUtc");
                try{if(previous.isEmpty()||now.toEpochMilli()-Instant.parse(previous).toEpochMilli()>60000)changed=true;}catch(Exception invalid){changed=true;}
                if(changed){profile.put("lastSyncUtc",now.toString());store.save(profile);}
                if(profile.optBoolean("analyticsConsent",false)){try{recordAnalyticsEvent(session,"sync_result","success",resourceBucket(transferBytes));}catch(Exception ignored){}}
                int slotCount=1;
                try{
                    Set<String> slots=accountVaultSlots(session);
                    if(!slots.isEmpty())slotCount=slots.contains(slot)?slots.size():slots.size()+1;
                }catch(Exception ignored){}
                lastAccountVaultSlotCount=slotCount;
                return conflicts;
            }catch(Exception syncFailure){
                if(!cancelled&&profile.optBoolean("analyticsConsent",false)){try{recordAnalyticsEvent(session,"sync_result","failure",resourceBucket(transferBytes));}catch(Exception ignored){}}
                if(!cancelled&&profile.optBoolean("deviceInventoryConsent",false)){
                    try{
                        recordSyncOutcome(profile,session,transferBytes,"failure",syncErrorCode(syncFailure));
                        profile.put("deviceInventoryState","visible");store.save(profile);
                    }catch(Exception telemetryFailure){
                        profile.put("deviceInventoryState","pending");store.save(profile);
                    }
                }
                throw syncFailure;
            }finally{CloudSettingsStore.clear(latest);if(response!=null)Arrays.fill(response,(byte)0);if(key!=null)Arrays.fill(key,(byte)0);if(local!=null)Arrays.fill(local,(byte)0);if(outer!=null)Arrays.fill(outer,(byte)0);for(byte[] inner:snapshots)Arrays.fill(inner,(byte)0);}
        }
    }
    private void recordSyncOutcome(JSONObject profile,CloudAuth.Session session,long bytes,
                                   String outcome,String errorCode)throws Exception{
        byte[] registered=null,result=null;
        try{
            JSONObject consent=new JSONObject()
                .put("p_consent",true)
                .put("p_platform",profile.optString("deviceInventoryPlatform","android"))
                .put("p_os_version",profile.optString("deviceInventoryOsVersion","unknown"))
                .put("p_app_version",profile.optString("deviceInventoryAppVersion","unknown"))
                .put("p_display_name",profile.optString("deviceInventoryDisplayName","Android app session"))
                .put("p_schema_version",1);
            registered=request("POST","rest/v1/rpc/lockvyn_register_cloud_device",consent,session.access,1024);
            JSONArray idValue=new JSONArray("["+new String(registered,StandardCharsets.UTF_8).trim()+"]");
            String registryId=idValue.getString(0);
            if(!VaultEngine.id(registryId))throw new Exception("Invalid cloud session registry response.");
            profile.put("deviceRegistryId",registryId);
            JSONObject report=new JSONObject()
                .put("p_outcome",outcome)
                .put("p_ciphertext_bytes",Math.min(67108864L,Math.max(0L,bytes)))
                .put("p_error_code",errorCode==null?JSONObject.NULL:errorCode);
            result=request("POST","rest/v1/rpc/lockvyn_record_cloud_sync_outcome",report,session.access,1024);
            if(!new String(result,StandardCharsets.UTF_8).trim().equals("true"))
                throw new Exception("Cloud sync outcome was not accepted.");
        }finally{
            if(registered!=null)Arrays.fill(registered,(byte)0);
            if(result!=null)Arrays.fill(result,(byte)0);
        }
    }
    private static String syncErrorCode(Exception error){
        String message=error.getMessage()==null?"":error.getMessage().toLowerCase(java.util.Locale.ROOT);
        if(message.contains("quota")||message.contains("storage limit"))return "quota_exceeded";
        if(message.contains("paused")||message.contains("suspended"))return "sync_suspended";
        if(message.contains("sign-in")||message.contains("session")||message.contains("auth"))return "auth";
        if(message.contains("network")||message.contains("reached")||error instanceof java.io.IOException)return "network";
        return "transport";
    }
    private static String stamp(SortedMap<String,String> rows)throws Exception{StringBuilder joined=new StringBuilder();for(Map.Entry<String,String> row:rows.entrySet()){if(joined.length()>0)joined.append('\n');joined.append(row.getKey()).append(':').append(row.getValue());}return hex(VaultEngine.sha(joined.toString().getBytes(StandardCharsets.UTF_8)));}
    List<byte[]> firstSnapshots(JSONObject pairing,CloudAuth.Session session)throws Exception{
        List<byte[]> snapshots=fetchVaultSnapshots(pairing.getString("vaultSlot"),pairing.getString("recoveryKey"),pairing.getString("vaultId"),session);
        if(snapshots.isEmpty())throw new Exception("No cloud backup yet. Sync the first device before joining.");
        return snapshots;
    }
    /** Downloads and outer-authenticates all encrypted snapshots in a cloud vault slot (empty list if none exist yet). */
    List<byte[]> fetchVaultSnapshots(String slot,String recoveryKey,String expectedVaultId,CloudAuth.Session session)throws Exception{
        byte[] key=CloudSnapshot.parseKey(recoveryKey),response=null;
        List<byte[]> snapshots=new ArrayList<>();
        try{
            if(isSyncSuspended(session))throw new Exception("Cloud sync is paused. Offline vault data and encrypted cloud snapshots are preserved.");
            response=request("GET","rest/v1/opaque_device_snapshots?select=device_slot,ciphertext_base64,ciphertext_sha256&vault_slot=eq."+slot+"&order=updated_at.desc&limit=64",null,session.access,16000000);
            JSONArray rows=StrictJson.array(new String(response,StandardCharsets.UTF_8));
            if(rows.length()==0)return snapshots;
            if(rows.length()>64)throw new Exception("Too many cloud devices.");
            String resolvedVaultId=expectedVaultId;
            Long expectedEpoch=null;
            for(int i=0;i<rows.length();i++){
                JSONObject row=rows.getJSONObject(i);String id=row.getString("device_slot"),hash=row.getString("ciphertext_sha256"),encoded=row.getString("ciphertext_base64");
                if(!VaultEngine.id(id)||!hash.matches("[0-9a-f]{64}")||encoded.length()>2800000)throw new Exception("Invalid cloud backup metadata.");
                byte[] blob=Base64.getDecoder().decode(encoded);
                try{
                    if(blob.length>CloudSnapshot.MAX_INNER+29||!hex(VaultEngine.sha(blob)).equals(hash))throw new Exception("Cloud backup checksum failed.");
                    byte[] inner;
                    try{inner=CloudSnapshot.open(blob,key,slot,id);}
                    catch(Exception authErr){throw new Exception("Incorrect vault master passphrase for this cloud account. Check your master passphrase and try again.");}
                    snapshots.add(inner);
                    JSONObject env=VaultEngine.parse(inner);
                    String rowVaultId=env.getString("vaultId");
                    if(resolvedVaultId==null)resolvedVaultId=rowVaultId;
                    else if(!rowVaultId.equals(resolvedVaultId))throw new Exception("Cloud vault identity mismatch. Check your devices before syncing.");
                    long rowEpoch=env.getLong("keyEpoch");
                    if(expectedEpoch==null)expectedEpoch=rowEpoch;
                    else if(expectedEpoch!=rowEpoch)throw new Exception("Cloud snapshots have mismatched key epochs. Sync your other devices first.");
                }finally{Arrays.fill(blob,(byte)0);}
            }
            return snapshots;
        }catch(Exception failed){
            for(byte[] inner:snapshots)Arrays.fill(inner,(byte)0);
            throw failed;
        }finally{Arrays.fill(key,(byte)0);if(response!=null)Arrays.fill(response,(byte)0);}
    }
    /** Lists distinct cloud vault slots belonging to the signed-in account so split vaults are detected. */
    Set<String> accountVaultSlots(CloudAuth.Session session)throws Exception{
        byte[] response=request("GET","rest/v1/opaque_device_snapshots?select=vault_slot&limit=64",null,session.access,65536);
        try{
            JSONArray rows=StrictJson.array(new String(response,StandardCharsets.UTF_8));
            if(rows.length()>64)throw new Exception("Invalid cloud vault summary.");
            Set<String> slots=new LinkedHashSet<>();
            for(int i=0;i<rows.length();i++){
                JSONObject row=rows.getJSONObject(i);
                String slot=row.optString("vault_slot","");
                if(slot.isEmpty())continue;
                if(!VaultEngine.id(slot))throw new Exception("Invalid cloud vault identifier.");
                slots.add(slot);
            }
            return slots;
        }finally{Arrays.fill(response,(byte)0);}
    }
    void deleteSnapshot(String vaultSlot,String deviceSlot,CloudAuth.Session session)throws Exception{
        if(!VaultEngine.id(vaultSlot)||!VaultEngine.id(deviceSlot))throw new Exception("Invalid cloud snapshot identifier.");
        byte[] response=request("DELETE","rest/v1/opaque_device_snapshots?vault_slot=eq."+vaultSlot+"&device_slot=eq."+deviceSlot,null,session.access,8192);
        Arrays.fill(response,(byte)0);
    }
    void deleteVaultSlot(String vaultSlot,CloudAuth.Session session)throws Exception{
        if(!VaultEngine.id(vaultSlot))throw new Exception("Invalid cloud vault identifier.");
        byte[] response=request("DELETE","rest/v1/opaque_device_snapshots?vault_slot=eq."+vaultSlot,null,session.access,8192);
        Arrays.fill(response,(byte)0);
    }
    /** Ephemeral device pairing transport. Uses the signed-in account and server RLS;
     * only public keys and ciphertext ever pass through Supabase. */
    void pairingCreate(DevicePairing host,CloudAuth.Session signed)throws Exception{
        JSONObject payload=new JSONObject()
            .put("session_id",host.sessionId)
            .put("owner_id",signed.owner)
            .put("initiator_public_key",host.publicKey)
            .put("state","waiting");
        byte[] body=request("POST","rest/v1/device_pairing_sessions?select=session_id,owner_id,initiator_public_key,joiner_public_key,sealed_pairing,state,expires_at",payload,signed.access,8192);
        try{
            JSONArray rows=StrictJson.array(new String(body,StandardCharsets.UTF_8));
            if(rows.length()!=1)throw new Exception("Device pairing session could not be created.");
            JSONObject row=rows.getJSONObject(0);
            if(!row.getString("owner_id").equals(signed.owner)||
               !row.getString("session_id").equals(host.sessionId)||
               !row.getString("initiator_public_key").equals(host.publicKey)||
               !row.getString("state").equals("waiting"))
                throw new Exception("Device pairing relay returned an unexpected session.");
        }finally{Arrays.fill(body,(byte)0);}
    }
    List<JSONObject> pairingListWaiting(CloudAuth.Session signed)throws Exception{
        byte[] body=request("GET","rest/v1/device_pairing_sessions?select=*&state=eq.waiting&order=created_at.desc&limit=5",null,signed.access,8192);
        try{
            JSONArray rows=StrictJson.array(new String(body,StandardCharsets.UTF_8));
            if(rows.length()>5)throw new Exception("Invalid pairing relay response.");
            List<JSONObject> waiting=new ArrayList<>();
            long now=System.currentTimeMillis();
            for(int i=0;i<rows.length();i++){
                JSONObject row=rows.getJSONObject(i);
                String sid=row.optString("session_id"),ownerId=row.optString("owner_id"),
                    initKey=row.optString("initiator_public_key"),state=row.optString("state");
                if(!VaultEngine.id(sid)||!ownerId.equals(signed.owner)||!state.equals("waiting")||
                   !row.isNull("joiner_public_key")||!row.isNull("sealed_pairing"))continue;
                if(Instant.parse(row.getString("expires_at")).toEpochMilli()<=now)continue;
                DevicePairing.parseKey(initKey);
                waiting.add(row);
            }
            return waiting;
        }finally{Arrays.fill(body,(byte)0);}
    }
    JSONObject pairingRead(DevicePairing session,CloudAuth.Session signed)throws Exception{
        byte[] body=request("GET","rest/v1/device_pairing_sessions?select=*&session_id=eq."+session.sessionId+"&limit=1",null,signed.access,8192);
        try{
            JSONArray rows=StrictJson.array(new String(body,StandardCharsets.UTF_8));
            if(rows.length()!=1)throw new Exception("This pairing session expired or was cancelled.");
            JSONObject row=rows.getJSONObject(0);
            if(!row.getString("owner_id").equals(signed.owner)||
               !row.getString("initiator_public_key").equals(session.initiatorKey)||
               !row.getString("session_id").equals(session.sessionId)||
               Instant.parse(row.getString("expires_at")).toEpochMilli()<=System.currentTimeMillis())
                throw new Exception("Pairing session does not match your cloud account.");
            return row;
        }finally{Arrays.fill(body,(byte)0);}
    }
    void pairingApprove(DevicePairing host,CloudAuth.Session signed,String recipientPublicKey,String sealedPayload)throws Exception{
        JSONObject body=new JSONObject().put("state","approved").put("sealed_pairing",sealedPayload);
        byte[] response=request("PATCH","rest/v1/device_pairing_sessions?session_id=eq."+host.sessionId+"&state=eq.requested&select=*",body,signed.access,8192);
        try{
            JSONArray rows=StrictJson.array(new String(response,StandardCharsets.UTF_8));
            if(rows.length()!=1)throw new Exception("Pairing was changed or expired before approval. Start over.");
            JSONObject row=rows.getJSONObject(0);
            if(!row.getString("owner_id").equals(signed.owner)||
               !row.getString("session_id").equals(host.sessionId)||
               !row.getString("initiator_public_key").equals(host.publicKey)||
               !row.getString("joiner_public_key").equals(recipientPublicKey)||
               !row.getString("sealed_pairing").equals(sealedPayload)||
               !row.getString("state").equals("approved"))
                throw new Exception("Pairing was changed before approval. Start over.");
        }finally{Arrays.fill(response,(byte)0);}
    }
    void pairingCancel(String sessionId,CloudAuth.Session signed)throws Exception{
        byte[] response=request("DELETE","rest/v1/device_pairing_sessions?session_id=eq."+sessionId,null,signed.access,8192);
        Arrays.fill(response,(byte)0);
    }
    void pairingRequest(DevicePairing session,CloudAuth.Session signed)throws Exception{
        JSONObject row=pairingRead(session,signed);
        if(!row.getString("state").equals("waiting"))throw new Exception("That pairing session has already been used.");
        byte[] response=request("POST","rest/v1/rpc/lockvyn_pairing_request",
            new JSONObject().put("p_session_id",session.sessionId).put("p_joiner_public_key",session.publicKey),signed.access,8192);
        try{if(!new String(response,StandardCharsets.UTF_8).trim().equals("true"))
            throw new Exception("This pairing session is already used or expired. Open Add new device again.");}
        finally{Arrays.fill(response,(byte)0);}
        JSONObject requested=pairingRead(session,signed);
        if(!requested.getString("state").equals("requested")||!requested.getString("joiner_public_key").equals(session.publicKey))
            throw new Exception("Another device requested this pairing session. Start a new pairing.");
    }
    String pairingSealed(DevicePairing session,CloudAuth.Session signed)throws Exception{
        JSONObject row=pairingRead(session,signed);
        String state=row.getString("state");
        if(!row.getString("joiner_public_key").equals(session.publicKey))
            throw new Exception("Pairing recipient changed. Please restart pairing.");
        if(state.equals("requested"))return null;
        if(!state.equals("approved")&&!state.equals("completed"))
            throw new Exception("Pairing was cancelled or rejected.");
        return row.getString("sealed_pairing");
    }
    void pairingComplete(DevicePairing session,CloudAuth.Session signed)throws Exception{
        byte[] response=request("POST","rest/v1/rpc/lockvyn_pairing_complete",
            new JSONObject().put("p_session_id",session.sessionId).put("p_joiner_public_key",session.publicKey),signed.access,8192);
        try{if(!new String(response,StandardCharsets.UTF_8).trim().equals("true"))
            throw new Exception("Pairing approval expired or did not match this device.");}
        finally{Arrays.fill(response,(byte)0);}
        if(!pairingRead(session,signed).getString("state").equals("completed"))
            throw new Exception("The pairing acknowledgement was not accepted.");
    }
    void unregisterDeviceInventory(CloudAuth.Session session)throws Exception{
        byte[] response=request("POST","rest/v1/rpc/lockvyn_unregister_cloud_device",new JSONObject(),session.access,1024);
        try{if(!new String(response,StandardCharsets.UTF_8).trim().equals("true"))
            throw new Exception("Device inventory consent could not be removed.");}
        finally{Arrays.fill(response,(byte)0);}
    }
    void signOut(CloudAuth.Session signedIn,CloudSettingsStore store)throws Exception{synchronized(GATE){auth.signOut(signedIn);check();store.forget();}}
    private static String hex(byte[] bytes){StringBuilder result=new StringBuilder();for(byte b:bytes)result.append(String.format(Locale.ROOT,"%02x",b&255));return result.toString();}
    @Override public void close(){cancelled=true;if(!persistingRefresh){HttpsURLConnection conn=connection;if(conn!=null)conn.disconnect();}}
}
