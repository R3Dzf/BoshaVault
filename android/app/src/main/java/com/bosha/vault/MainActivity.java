package com.bosha.vault;

import android.app.*;
import android.content.*;
import android.content.ClipboardManager;
import android.net.Uri;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.*;
import android.provider.Settings;
import android.text.*;
import android.text.InputType;
import android.view.*;
import android.view.autofill.AutofillManager;
import android.widget.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import org.json.*;

public final class MainActivity extends Activity {
    private VaultEngine engine;
    private LinearLayout root;
    private ListView list;
    private BaseAdapter entryAdapter;
    private TextView vaultStats;
    private TextView autofillSettingsStatus;
    private Button autofillSettingsButton;
    private ConnectivityManager announcementConnectivity;
    private ConnectivityManager.NetworkCallback announcementNetworkCallback;
    private final Object announcementLock=new Object();
    private boolean announcementFetchBusy;
    private final List<JSONObject> displayedEntries=new ArrayList<>();
    private String folderFilter;

    private final ExecutorService worker=Executors.newSingleThreadExecutor(),cloudWorker=Executors.newSingleThreadExecutor();
    private final Handler handler=new Handler(Looper.getMainLooper());
    private volatile int epoch; private int timeout=2,attempts; private volatile boolean active; private boolean busy; private long lastTouch,retryAfter,clipboardUntil;
    private String filter="all",search="",clipboard,undoEntryId;private long undoUntil;private volatile boolean cloudOpen;private volatile long nextCloudCheck;private long autoSessionUntil;private TextView syncStatus;private volatile CloudClient autoClient;private volatile CloudAuth.Session autoSession;private String autoSessionSlot;
    private byte[] exportBytes,pendingImport; private volatile LocalTransfer pendingTransfer;
    private String scannedPairing,scannedCloud,scannedSecure;
    private int authenticatorDialogs;
    private long authGraceUntil;
    private static final long AUTH_GRACE_MS=90000L;
    private boolean screenLocked(){
        android.app.KeyguardManager km=(android.app.KeyguardManager)getSystemService(KEYGUARD_SERVICE);
        android.os.PowerManager pm=(android.os.PowerManager)getSystemService(POWER_SERVICE);
        return (km!=null&&km.isKeyguardLocked())||(pm!=null&&!pm.isInteractive());
    }
    private final List<AlertDialog> dialogs=new ArrayList<>();
    private final Runnable tick=new Runnable(){public void run(){
        if(!active&&authGraceUntil>0&&(SystemClock.elapsedRealtime()>=authGraceUntil||screenLocked()))lock();
        if(active&&engine!=null&&engine.isOpen()&&SystemClock.elapsedRealtime()-lastTouch>timeout*60000L)lock();
        if(active&&engine!=null&&engine.isOpen())autoSyncTick();
        handler.postDelayed(this,1000);
    }};
    @Override public void onCreate(Bundle b){super.onCreate(b);try{engine=Store.engine(this);CloudSyncJob.schedule(this);}catch(Exception e){Ui.error(this,e);finish();return;}handler.post(tick);}
    @Override protected void onStart(){
        super.onStart();
        boolean resume=authGraceUntil>0&&SystemClock.elapsedRealtime()<authGraceUntil
            &&!screenLocked()&&engine!=null&&engine.isOpen()&&authenticatorDialogs>0;
        active=true;authGraceUntil=0;registerAnnouncementConnectivity();
        if(resume){lastTouch=SystemClock.elapsedRealtime();return;}
        for(AlertDialog dlg:new ArrayList<>(dialogs))dlg.dismiss();
        dialogs.clear();authenticatorDialogs=0;
        worker.execute(()->engine.close());showLock();
    }
    @Override protected void onResume(){super.onResume();refreshAutofillSettingsState();if(announcementAlertsEnabled())requestAnnouncements(false);if(scannedPairing!=null){String code=scannedPairing;scannedPairing=null;showPairing(Store.vault(this).exists(),code);}if(scannedCloud!=null){String code=scannedCloud;scannedCloud=null;joinCloud(code);}if(scannedSecure!=null&&(!Store.vault(this).exists()||engine.isOpen())){String code=scannedSecure;scannedSecure=null;connectToPc(code);}}
    @Override protected void onStop(){
        super.onStop();active=false;unregisterAnnouncementConnectivity();
        if(authenticatorDialogs>0&&engine!=null&&engine.isOpen()&&!screenLocked()&&!busy){
            authGraceUntil=SystemClock.elapsedRealtime()+AUTH_GRACE_MS;return;
        }
        authGraceUntil=0;epoch++;autoSession=null;
        CloudClient running=autoClient;if(running!=null)running.close();
        cancelLocalTransfer();
        for(AlertDialog dlg:new ArrayList<>(dialogs))dlg.dismiss();
        dialogs.clear();authenticatorDialogs=0;
        displayedEntries.clear();list=null;entryAdapter=null;vaultStats=null;syncStatus=null;
        if(root!=null)root.removeAllViews();
        worker.execute(()->engine.close());
    }
    @Override protected void onDestroy(){
        authGraceUntil=0;unregisterAnnouncementConnectivity();handler.removeCallbacks(tick);
        for(AlertDialog dlg:new ArrayList<>(dialogs))dlg.dismiss();
        dialogs.clear();authenticatorDialogs=0;
        if(engine!=null)engine.close();
        worker.shutdown();cloudWorker.shutdown();super.onDestroy();
    }
    @Override public boolean dispatchTouchEvent(android.view.MotionEvent e){lastTouch=SystemClock.elapsedRealtime();return super.dispatchTouchEvent(e);}
    @Override public void onUserInteraction(){super.onUserInteraction();lastTouch=SystemClock.elapsedRealtime();}
    @Override public void onBackPressed(){if(engine.isOpen()){lock();}else super.onBackPressed();}
    interface Work{void run()throws Exception;}
    private void task(Work action,Runnable done){
        if(busy)return;busy=true;int stamp=epoch;
        worker.execute(()->{Exception failure=null;try{action.run();}catch(Exception e){failure=e;}if(!active||stamp!=epoch)engine.close();Exception error=failure;runOnUiThread(()->{busy=false;if(!active||stamp!=epoch)return;if(error!=null)Ui.error(this,error);else{nextCloudCheck=0;done.run();}});});
    }
    private void cancelLocalTransfer(){LocalTransfer current=pendingTransfer;pendingTransfer=null;if(current!=null)current.cancel();}
    private void lock(){authGraceUntil=0;authenticatorDialogs=0;autoSession=null;autoSessionSlot=null;autoSessionUntil=0;epoch++;undoEntryId=null;CloudClient running=autoClient;if(running!=null)running.close();cancelLocalTransfer();for(AlertDialog d:new ArrayList<>(dialogs))d.dismiss();dialogs.clear();displayedEntries.clear();list=null;entryAdapter=null;vaultStats=null;syncStatus=null;clearClipboard();if(!active&&root!=null)root.removeAllViews();worker.execute(()->engine.close());showLock();}
    private void autoSyncTick(){
        long now=SystemClock.elapsedRealtime();if(cloudOpen||busy||now<nextCloudCheck)return;nextCloudCheck=now+12000;
        int stamp=epoch;cloudWorker.execute(()->{
            JSONObject profile=null;CloudClient client=null;String result="Cloud not connected · open Sync";
            try{
                synchronized(CloudClient.GATE){
                    String id=engine.snapshot().getString("vaultId");CloudSettingsStore store=new CloudSettingsStore(this);profile=store.load(id);
                    if(profile==null)return;
                    if(!profile.optBoolean("autoSync",true)){result="Cloud paused on this phone";return;}
                    result="Cloud synced · up to date";
                    client=new CloudClient(()->{if(!active||stamp!=epoch||cloudOpen||!engine.isOpen())throw new IOException("Cloud operation cancelled.");},getPackageVersion());autoClient=client;
                    CloudAuth.Session signed=autoSession;
                    if(signed==null||SystemClock.elapsedRealtime()>=autoSessionUntil||!signed.owner.equals(profile.getString("ownerId"))||!profile.getString("vaultSlot").equals(autoSessionSlot)){
                        signed=client.refresh(profile,store);
                        if(client.auth.factors(signed).requiresChallenge(signed)){autoSession=null;result="Cloud paused · verify 2FA in Sync";nextCloudCheck=SystemClock.elapsedRealtime()+60000;return;}
                        autoSession=signed;autoSessionSlot=profile.getString("vaultSlot");autoSessionUntil=SystemClock.elapsedRealtime()+45000;
                    }
                    int conflicts=client.syncAutomatic(engine,null,profile,store,signed);
                    boolean canonicalSlot=CloudSnapshot.accountVaultSlot(signed.owner).equals(profile.getString("vaultSlot"));
                    if(client.lastAccountVaultSlotCount>1&&!canonicalSlot)result="⚠ Multiple vaults on account · open Sync";
                    else if(conflicts>0)result="Cloud synced · "+conflicts+" conflict copies";
                }
            }catch(Exception e){autoSession=null;result="Cloud offline · changes retry automatically";}
            finally{CloudSettingsStore.clear(profile);if(client!=null)client.close();autoClient=null;String status=result;runOnUiThread(()->{if(active&&stamp==epoch&&syncStatus!=null){syncStatus.setText(status);if(status.startsWith("Cloud synced")||status.startsWith("⚠"))renderList();}});}
        });
    }
    private void toast(String s){Toast.makeText(this,s,Toast.LENGTH_LONG).show();}
    private void showLock(){
        if(!active)return;root=Ui.screen(this);Ui.gap(root,24);LinearLayout logo=Ui.card(this,Ui.SOFT);logo.addView(Ui.brandIcon(this,64));logo.addView(Ui.text(this,"Your private space.",27,Ui.INK,true));Ui.gap(logo,9);logo.addView(Ui.text(this,"Encrypted. Local. Yours.",14,Ui.MUTED,false));root.addView(logo);Ui.gap(root,17);
        boolean exists=Store.vault(this).exists();root.addView(Ui.text(this,exists?"Welcome back":"Create your private vault",25,Ui.INK,true));Ui.gap(root,9);root.addView(Ui.text(this,exists?"Unlock with your master passphrase.":"Choose a unique passphrase with at least 16 characters. A long phrase is easier to remember.",13,Ui.MUTED,false));Ui.gap(root,25);
        EditText master=Ui.field(root,"Master passphrase","",true,1024),confirm=exists?null:Ui.field(root,"Confirm passphrase","",true,1024);
        root.addView(Ui.button(this,exists?"Unlock vault →":"Create encrypted vault →",true,()->{
            if(SystemClock.elapsedRealtime()<retryAfter){toast("Please wait before trying another passphrase.");return;}String password=master.getText().toString();if(confirm!=null&&!password.equals(confirm.getText().toString())){toast("Passphrases do not match.");return;}master.setText("");if(confirm!=null)confirm.setText("");
            task(()->{try{if(exists)engine.open(password);else engine.create(password);attempts=0;}catch(Exception error){attempts++;retryAfter=SystemClock.elapsedRealtime()+Math.min(30000,1000L<<Math.min(attempts,5));throw error;}},this::showVault);
        }));
        if(exists&&Biometrics.available(this))root.addView(Ui.button(this,"Unlock with fingerprint",false,()->Biometrics.unlock(this,(key,error)->{if(error!=null){Ui.error(this,error);return;}task(()->{try{engine.openWithKey(key);}finally{Arrays.fill(key,(byte)0);}},this::showVault);} )));
        if(!exists)root.addView(Ui.button(this,"Sign in to cloud vault",false,this::signInToCloudVault));
        root.addView(Ui.button(this,"Import encrypted vault",false,this::chooseImport));
        root.addView(Ui.button(this,"Check for app updates",false,this::appUpdates));
        if(!exists)root.addView(Ui.button(this,"Receive from your Windows app",false,()->showPairing(false)));
        Ui.gap(root,16);String installedVersion="";try{installedVersion=AndroidUpdater.installed(this).versionName;}catch(Exception ignored){}
        root.addView(Ui.text(this,"Lockvyn v"+installedVersion+" · works offline\nA lost passphrase cannot be reset. Keep an encrypted backup.",11,Ui.MUTED,false));
        if(pendingImport!=null)handler.post(()->importPrompt(pendingImport));
    }
    private void showVault(){
        if(!engine.isOpen()||!active)return;
        if(scannedSecure!=null){String code=scannedSecure;scannedSecure=null;handler.post(()->connectToPc(code));}lastTouch=SystemClock.elapsedRealtime();list=null;entryAdapter=null;displayedEntries.clear();root=Ui.fixedScreen(this);
        LinearLayout top=new LinearLayout(this);top.setGravity(Gravity.CENTER_VERTICAL);top.addView(Ui.text(this,"Lockvyn",21,Ui.INK,true),new LinearLayout.LayoutParams(0,-2,1));
        TextView lock=Ui.text(this,"Lock",13,Ui.PURPLE,true);lock.setPadding(Ui.dp(this,12),Ui.dp(this,12),Ui.dp(this,12),Ui.dp(this,12));lock.setOnClickListener(v->lock());top.addView(lock);root.addView(top);
        LinearLayout heading=new LinearLayout(this);heading.setGravity(Gravity.CENTER_VERTICAL);
        String title=filter.equals("trash")?"Your trash":filter.equals("favorites")?"Your favorites":filter.equals("health")?"Review":"Your Vault";
        heading.addView(Ui.text(this,title,27,Ui.INK,true),new LinearLayout.LayoutParams(0,-2,1));
        Button options=Ui.button(this,"Tools",false,this::options);
        LinearLayout.LayoutParams toolParams=new LinearLayout.LayoutParams(-2,Ui.dp(this,48));
        toolParams.leftMargin=Ui.dp(this,10);heading.addView(options,toolParams);root.addView(heading);
        vaultStats=Ui.text(this,"",12,Ui.MUTED,false);Ui.gap(root,8);root.addView(vaultStats);
        Button add=Ui.button(this,"+ Add login",true,()->edit(null));
        add.setContentDescription("Add a new login to your encrypted vault");
        root.addView(add);Ui.gap(root,10);
        EditText find=Ui.field(root,"Search your vault",search,false,200);find.setHint("Name, username or website");find.addTextChangedListener(new TextWatcher(){public void beforeTextChanged(CharSequence s,int a,int c,int f){}public void onTextChanged(CharSequence s,int a,int b,int c){search=s.toString();renderList();}public void afterTextChanged(Editable e){}});
        LinearLayout tabs=new LinearLayout(this);
        String[] values={"all","favorites","health","trash"},labels={"All","Favorites","Review","Trash"};
        for(int i=0;i<4;i++){
            final String value=values[i];
            TextView chip=Ui.filterChip(this,labels[i],filter.equals(value),()->{filter=value;showVault();});
            LinearLayout.LayoutParams chipParams=new LinearLayout.LayoutParams(0,-2,1);
            chipParams.setMargins(Ui.dp(this,3),0,Ui.dp(this,3),0);
            tabs.addView(chip,chipParams);
        }
        root.addView(tabs);Ui.gap(root,8);
        try{
            List<String> names=new ArrayList<>();names.add("All folders");names.addAll(FolderCatalog.choices(engine.snapshot()));Spinner folders=new Spinner(this);
            folders.setAdapter(new ArrayAdapter<String>(this,android.R.layout.simple_spinner_dropdown_item,names));int selected=0;for(int i=1;i<names.size();i++)if(names.get(i).equalsIgnoreCase(folderFilter))selected=i;folders.setSelection(selected);root.addView(folders,new LinearLayout.LayoutParams(-1,Ui.dp(this,44)));
            folders.setOnItemSelectedListener(new AdapterView.OnItemSelectedListener(){public void onItemSelected(AdapterView<?> p,View v,int pos,long id){folderFilter=pos==0?null:names.get(pos);renderList();}public void onNothingSelected(AdapterView<?> p){}});
        }catch(Exception e){Ui.error(this,e);}
        FrameLayout area=new FrameLayout(this);list=new ListView(this);list.setDivider(new android.graphics.drawable.ColorDrawable(Ui.BG));
        list.setDividerHeight(Ui.dp(this,8));
        // ListView's default pressed selector is a rectangular overlay even
        // when the actual login card has rounded corners.
        list.setSelector(new android.graphics.drawable.ColorDrawable(android.graphics.Color.TRANSPARENT));
        list.setVerticalScrollBarEnabled(true);
        list.setScrollBarStyle(View.SCROLLBARS_INSIDE_OVERLAY);
        list.setScrollBarSize(Ui.dp(this,3));
        list.setFadingEdgeLength(0);
        list.setPadding(0,Ui.dp(this,6),0,0);list.setClipToPadding(false);area.addView(list,new FrameLayout.LayoutParams(-1,-1));
        TextView empty=Ui.text(this,"No logins here. Change the section, folder or search, or add a login above.",14,Ui.MUTED,false);empty.setGravity(Gravity.CENTER);empty.setPadding(Ui.dp(this,14),Ui.dp(this,14),Ui.dp(this,14),Ui.dp(this,14));area.addView(empty,new FrameLayout.LayoutParams(-1,-1));list.setEmptyView(empty);root.addView(area,new LinearLayout.LayoutParams(-1,0,1));
        entryAdapter=new BaseAdapter(){
            public int getCount(){return displayedEntries.size();}public Object getItem(int position){return displayedEntries.get(position);}public long getItemId(int position){return position;}
            public View getView(int position,View recycled,ViewGroup parent){
                LinearLayout row;TextView[] text;
                if(recycled==null){row=Ui.column(MainActivity.this);int pad=Ui.dp(MainActivity.this,15);row.setPadding(pad,pad,pad,pad);android.graphics.drawable.GradientDrawable surface=Ui.shape(Ui.WHITE,Ui.dp(MainActivity.this,14));
                    surface.setStroke(Math.max(1,Ui.dp(MainActivity.this,1)),Ui.BORDER);
                    row.setBackground(new android.graphics.drawable.RippleDrawable(
                        android.content.res.ColorStateList.valueOf(0x206558D9),
                        surface,Ui.shape(android.graphics.Color.WHITE,Ui.dp(MainActivity.this,14))));
                    row.setElevation(0f);row.setStateListAnimator(null);
                    text=new TextView[]{Ui.text(MainActivity.this,"",16,Ui.INK,true),Ui.text(MainActivity.this,"",12,Ui.MUTED,false),Ui.text(MainActivity.this,"",11,Ui.PURPLE,false)};for(TextView t:text){t.setSingleLine(true);t.setEllipsize(TextUtils.TruncateAt.END);row.addView(t);Ui.gap(row,5);}row.setTag(text);}else{row=(LinearLayout)recycled;text=(TextView[])row.getTag();}
                JSONObject e=displayedEntries.get(position);text[0].setText(e.optString("title")+(e.optBoolean("favorite")?"   ★":""));text[1].setText(e.optString("username"));text[2].setText(e.optString("folder"));return row;
            }
        };list.setAdapter(entryAdapter);list.setOnItemClickListener((parent,view,position,id)->{if(position<displayedEntries.size())detail(displayedEntries.get(position));});renderList();
        if(undoEntryId!=null&&SystemClock.elapsedRealtime()<undoUntil){String id=undoEntryId;Button undo=Ui.button(this,"Login moved to trash · Undo",false,()->task(()->{
            JSONArray entries=engine.snapshot().getJSONArray("entries");for(int i=0;i<entries.length();i++){JSONObject entry=entries.getJSONObject(i);if(entry.getString("id").equals(id)&&entry.getBoolean("deleted")&&!entry.optBoolean("purged")){JSONObject copy=new JSONObject(entry.toString());copy.put("deleted",false);engine.upsert(copy);return;}}
        },()->{undoEntryId=null;showVault();}));root.addView(undo);handler.postDelayed(()->{if(id.equals(undoEntryId)&&SystemClock.elapsedRealtime()>=undoUntil){undoEntryId=null;undo.setVisibility(View.GONE);}},Math.max(1,undoUntil-SystemClock.elapsedRealtime()));}
        syncStatus=Ui.text(this,"Cloud · checking when connected",11,Ui.MUTED,false);root.addView(syncStatus);
        LinearLayout nav=Ui.bottomNavigation(this,
            new String[]{"Vault","Sync","Backup","Settings"},
            new int[]{Ui.drawableId(this,"ic_nav_vault"),Ui.drawableId(this,"ic_nav_sync"),
                Ui.drawableId(this,"ic_nav_backup"),Ui.drawableId(this,"ic_nav_settings")},
            0,new Runnable[]{this::showVault,this::syncHub,this::backupHub,this::settings});
        root.addView(nav,new LinearLayout.LayoutParams(-1,-2));
    }
    private void renderList(){
        if(list==null||entryAdapter==null||!engine.isOpen())return;
        try{
            JSONArray entries=engine.snapshot().getJSONArray("entries");Set<String> pending=new HashSet<>();for(PasswordHealth.Finding f:PasswordHealth.audit(entries))if(!f.acknowledged)pending.add(f.id);int count=0;displayedEntries.clear();
            for(int i=0;i<entries.length();i++){
                JSONObject e=entries.getJSONObject(i);if(!e.getBoolean("deleted"))count++;if(e.getBoolean("purged")||e.getBoolean("deleted")!=filter.equals("trash"))continue;
                if(filter.equals("favorites")&&!e.getBoolean("favorite"))continue;if(filter.equals("health")&&!pending.contains(e.getString("id")))continue;if(folderFilter!=null&&!folderFilter.equalsIgnoreCase(e.getString("folder")))continue;
                String haystack=(e.getString("title")+" "+e.getString("username")+" "+e.getString("url")+" "+e.getString("folder")).toLowerCase(Locale.ROOT);if(!haystack.contains(search.toLowerCase(Locale.ROOT)))continue;displayedEntries.add(e);
            }
            displayedEntries.sort((a,b)->{int favorite=Boolean.compare(b.optBoolean("favorite"),a.optBoolean("favorite"));return favorite!=0?favorite:a.optString("title").compareToIgnoreCase(b.optString("title"));});
            vaultStats.setText(count+" saved logins · "+pending.size()+" to review · "+displayedEntries.size()+" shown");entryAdapter.notifyDataSetChanged();
        }catch(Exception e){Ui.error(this,e);}
    }
    private void options(){
        LinearLayout b=Ui.column(this);AlertDialog d=dialog("Vault tools",b);
        b.addView(Ui.button(this,"Generate password",false,()->{d.dismiss();generator();}));
        b.addView(Ui.button(this,"Folders",false,()->{d.dismiss();folders();}));
    }
    private void appUpdates(){
        if(busy){toast("Finish the current vault action before updating.");return;}
        task(engine::close,()->{for(AlertDialog d:new ArrayList<>(dialogs))clearCloudFields(d.getWindow().getDecorView());lock();startActivity(new Intent(this,UpdateActivity.class));});
    }
    private void folders(){
        try{
            LinearLayout b=Ui.column(this);b.addView(Ui.text(this,"Folders classify your logins independently of All, Favorites, Review and Trash. Choose a folder above the list, or assign one while editing.",13,Ui.MUTED,false));List<String> names=FolderCatalog.choices(engine.snapshot());Spinner select=new Spinner(this);ArrayAdapter<String> adapter=new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,names);select.setAdapter(adapter);b.addView(select);AlertDialog d=dialog("Folders",b);
            b.addView(Ui.button(this,"Show this folder",true,()->{folderFilter=(String)select.getSelectedItem();d.dismiss();showVault();}));
            b.addView(Ui.button(this,"Add a new folder",false,()->addFolder(name->{if(!names.contains(name)){names.add(name);adapter.notifyDataSetChanged();}select.setSelection(names.indexOf(name));showVault();})));
        }catch(Exception e){Ui.error(this,e);}
    }
    private void addFolder(Consumer<String> added){
        LinearLayout b=Ui.column(this);EditText name=Ui.field(b,"New folder name","",false,100);AlertDialog d=dialog("New folder",b);
        b.addView(Ui.button(this,"Add folder",true,()->{try{String typed=FolderCatalog.normalize(name.getText().toString());String canonical=typed;for(String existing:FolderCatalog.choices(engine.snapshot()))if(existing.equalsIgnoreCase(typed)){canonical=existing;break;}final String value=canonical;task(()->engine.addFolder(value),()->{d.dismiss();added.accept(value);});}catch(Exception e){toast(e.getMessage());}}));
    }
    private AlertDialog dialog(String title,LinearLayout body){ScrollView scroll=new ScrollView(this);scroll.setScrollBarSize(Ui.dp(this,3));scroll.setScrollBarStyle(View.SCROLLBARS_INSIDE_OVERLAY);int p=Ui.dp(this,22);body.setPadding(p,p,p,p);scroll.addView(body);AlertDialog d=new AlertDialog.Builder(this).setTitle(title).setView(scroll).setNegativeButton("Close",null).create();dialogs.add(d);d.setOnDismissListener(x->dialogs.remove(d));d.show();Window w=d.getWindow();w.setFlags(WindowManager.LayoutParams.FLAG_SECURE,WindowManager.LayoutParams.FLAG_SECURE);
        // Some forms add fields after showing. AlertDialog otherwise marks the initially
        // non-editable window ALT_FOCUSABLE_IM and prevents the soft keyboard.
        w.clearFlags(WindowManager.LayoutParams.FLAG_ALT_FOCUSABLE_IM);w.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        final Window.Callback orig=w.getCallback();
        if(orig!=null)w.setCallback((Window.Callback)java.lang.reflect.Proxy.newProxyInstance(Window.Callback.class.getClassLoader(),new Class<?>[]{Window.Callback.class},(proxy,method,args)->{
            String name=method.getName();if("dispatchTouchEvent".equals(name)||"dispatchKeyEvent".equals(name))lastTouch=SystemClock.elapsedRealtime();
            try{return method.invoke(orig,args);}catch(java.lang.reflect.InvocationTargetException ex){throw ex.getTargetException();}
        }));
        return d;}
    private void detail(JSONObject entry){
        try{
            LinearLayout b=Ui.column(this);b.addView(Ui.text(this,entry.getString("url").isEmpty()?"No website saved":VaultEngine.host(entry.getString("url")),12,Ui.MUTED,false));b.addView(Ui.text(this,"Folder: "+entry.getString("folder"),12,Ui.PURPLE,false));Ui.gap(b,16);
            b.addView(Ui.text(this,"Username / email",12,Ui.MUTED,false));b.addView(Ui.text(this,entry.getString("username"),16,Ui.INK,false));b.addView(Ui.button(this,"Copy username",false,()->copy(entry.optString("username"))));Ui.gap(b,15);TextView password=Ui.text(this,"••••••••••••••••",20,Ui.INK,false);b.addView(password);
            b.addView(Ui.button(this,"Show for 15 seconds",false,()->{password.setText(entry.optString("password"));handler.postDelayed(()->password.setText("••••••••••••••••"),15000);}));b.addView(Ui.button(this,"Copy password",true,()->copy(entry.optString("password"))));Ui.gap(b,15);b.addView(Ui.text(this,entry.getString("notes"),13,Ui.INK,false));AlertDialog d=dialog(entry.getString("title"),b);
            b.addView(Ui.button(this,"Edit login",false,()->{d.dismiss();edit(entry);}));if(!entry.getString("url").isEmpty())b.addView(Ui.button(this,"Open website",false,()->startActivity(new Intent(Intent.ACTION_VIEW,Uri.parse(entry.optString("url"))))));
            boolean deleted=entry.getBoolean("deleted");b.addView(Ui.button(this,deleted?"Restore login":"Move to trash",false,()->task(()->{JSONObject copy=new JSONObject(entry.toString());copy.put("deleted",!deleted);engine.upsert(copy);},()->{undoEntryId=deleted?null:entry.optString("id");undoUntil=SystemClock.elapsedRealtime()+15000;d.dismiss();showVault();})));
            if(deleted)b.addView(Ui.button(this,"Delete permanently",false,()->new AlertDialog.Builder(this).setTitle("Delete permanently?").setMessage("Remove this login from the vault with no restore option? Older exported backups and unsynced devices may still hold their previous encrypted copy.").setNegativeButton("Cancel",null).setPositiveButton("Delete permanently",(x,w)->task(()->engine.deletePermanently(entry.getString("id")),()->{clearClipboard();d.dismiss();toast("Permanently deleted. Sync your other devices.");showVault();})).show()));
            if(!deleted)for(PasswordHealth.Finding f:PasswordHealth.audit(engine.snapshot().getJSONArray("entries")))if(f.id.equals(entry.getString("id"))){
                b.addView(Ui.text(this,(f.acknowledged?"Reviewed: ":"Review: ")+String.join("; ",f.reasons),12,Ui.MUTED,false));
                if(!f.acknowledged)b.addView(Ui.button(this,"I reviewed this login",false,()->new AlertDialog.Builder(this).setTitle("Confirm review").setMessage("I checked the warnings and accept this password for this login. Remove it from Review? Warnings return if the password or its risks change.").setNegativeButton("Cancel",null).setPositiveButton("Confirm review",(x,w)->task(()->engine.acknowledgeReview(entry.getString("id")),()->{d.dismiss();showVault();})).show()));
            }
        }catch(Exception e){Ui.error(this,e);}
    }
    private void edit(JSONObject original){
        try{
            JSONObject entry=original==null?VaultEngine.blank():new JSONObject(original.toString());LinearLayout page=Ui.column(this),body=Ui.column(this);int p=Ui.dp(this,20);page.setPadding(p,p,p,p);body.setPadding(0,Ui.dp(this,12),0,Ui.dp(this,16));
            page.addView(Ui.text(this,original==null?"Add a new login":"Edit login",24,Ui.INK,true));
            EditText title=Ui.field(body,"Name",entry.getString("title"),false,200),username=Ui.field(body,"Username / email",entry.getString("username"),false,2000),password=Ui.field(body,"Password",entry.getString("password"),true,4096);
            body.addView(Ui.button(this,"Generate password · choose rules",false,()->generator(value->password.setText(value))));
            EditText url=Ui.field(body,"Website (https://example.com)",entry.getString("url"),false,2048);
            LinearLayout optional=Ui.column(this);optional.setVisibility(View.GONE);
            optional.addView(Ui.text(this,"Folder",12,Ui.MUTED,false));List<String> names=FolderCatalog.choices(engine.snapshot());String current=entry.getString("folder");if(!names.contains(current)&&!current.isEmpty())names.add(current);Spinner folder=new Spinner(this);ArrayAdapter<String> adapter=new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,names);folder.setAdapter(adapter);folder.setSelection(Math.max(0,names.indexOf(current)));optional.addView(folder);
            optional.addView(Ui.button(this,"+ New folder",false,()->addFolder(name->{if(!names.contains(name)){names.add(name);adapter.notifyDataSetChanged();}folder.setSelection(names.indexOf(name));})));
            EditText notes=Ui.field(optional,"Private notes",entry.getString("notes"),false,32000);notes.setSingleLine(false);notes.setMinLines(2);notes.setMaxLines(6);CheckBox favorite=new CheckBox(this);favorite.setText("Add to favorites");favorite.setChecked(entry.getBoolean("favorite"));optional.addView(favorite);
            body.addView(Ui.button(this,"Folder, notes & favorite ▾",false,()->optional.setVisibility(optional.getVisibility()==View.GONE?View.VISIBLE:View.GONE)));body.addView(optional);
            ScrollView scroll=new ScrollView(this);scroll.setFillViewport(false);scroll.addView(body);page.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
            LinearLayout footer=Ui.column(this);page.addView(footer);AlertDialog d=new AlertDialog.Builder(this).setView(page).create();dialogs.add(d);d.setOnDismissListener(x->{dialogs.remove(d);password.setText("");username.setText("");notes.setText("");});
            footer.addView(Ui.button(this,"Save login",true,()->{
                String name=title.getText().toString().trim(),website=url.getText().toString().trim();
                if(name.isEmpty()){title.setError("Give this login a name.");title.requestFocus();return;}
                try{if(!website.isEmpty())VaultEngine.host(website);}catch(Exception invalid){url.setError(invalid.getMessage());url.requestFocus();return;}
                try{entry.put("title",name).put("username",username.getText().toString()).put("password",password.getText().toString()).put("url",website).put("folder",FolderCatalog.normalize((String)folder.getSelectedItem())).put("notes",notes.getText().toString()).put("favorite",favorite.isChecked());task(()->engine.upsert(entry),()->{d.dismiss();showVault();});}catch(Exception failure){Ui.error(this,failure);}
            }));footer.addView(Ui.button(this,"Cancel",false,d::dismiss));
            d.show();d.getWindow().setLayout(-1,-1);d.getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,WindowManager.LayoutParams.FLAG_SECURE);d.getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        }catch(Exception e){Ui.error(this,e);}
    }
    private void generator(){generator(null);}
    private void generator(Consumer<String> use){
        PasswordOptions defaults=GeneratorPreferences.load(this);LinearLayout b=Ui.column(this);b.addView(Ui.text(this,"Default length starts at 24. Choose the website's required rules; 16 or more characters are recommended.",13,Ui.MUTED,false));
        EditText value=Ui.field(b,"Generated on this device","",false,128);value.setKeyListener(null);EditText length=Ui.field(b,"Length (8–128)",Integer.toString(defaults.length),false,3);length.setInputType(InputType.TYPE_CLASS_NUMBER);
        CheckBox lower=check(b,"Lowercase letters (a–z)",defaults.lowercase),upper=check(b,"Uppercase letters (A–Z)",defaults.uppercase),digits=check(b,"Digits (0–9)",defaults.digits),symbols=check(b,"Symbols",defaults.symbols),ambiguous=check(b,"Exclude ambiguous characters (0, O, 1, I, l)",defaults.excludeAmbiguous);
        EditText allowed=Ui.field(b,"Allowed symbols (only these will be used)",defaults.allowedSymbols,false,32),minDigits=Ui.field(b,"Minimum digits when enabled",Integer.toString(defaults.minimumDigits),false,3),minSymbols=Ui.field(b,"Minimum symbols when enabled",Integer.toString(defaults.minimumSymbols),false,3);minDigits.setInputType(InputType.TYPE_CLASS_NUMBER);minSymbols.setInputType(InputType.TYPE_CLASS_NUMBER);
        TextView status=Ui.text(this,"",12,Ui.MUTED,false);b.addView(status);
        Callable<PasswordOptions> read=()->{PasswordOptions o=new PasswordOptions();o.length=Integer.parseInt(length.getText().toString());o.lowercase=lower.isChecked();o.uppercase=upper.isChecked();o.digits=digits.isChecked();o.symbols=symbols.isChecked();o.excludeAmbiguous=ambiguous.isChecked();o.allowedSymbols=allowed.getText().toString();o.minimumDigits=Integer.parseInt(minDigits.getText().toString());o.minimumSymbols=Integer.parseInt(minSymbols.getText().toString());o.validate();return o;};
        TextWatcher changed=new TextWatcher(){public void beforeTextChanged(CharSequence s,int a,int c,int f){}public void onTextChanged(CharSequence s,int a,int c,int n){value.setText("");}public void afterTextChanged(Editable e){}};for(EditText field:new EditText[]{length,allowed,minDigits,minSymbols})field.addTextChangedListener(changed);for(CheckBox c:new CheckBox[]{lower,upper,digits,symbols,ambiguous})c.setOnCheckedChangeListener((button,enabled)->value.setText(""));
        try{value.setText(defaults.generate());}catch(Exception e){status.setText(e.getMessage());}AlertDialog d=dialog("Generate password",b);
        b.addView(Ui.button(this,"Generate again",false,()->{try{value.setText(read.call().generate());status.setText("");}catch(Exception e){status.setText(e instanceof NumberFormatException?"Enter whole numbers for length and minimum counts.":e.getMessage());}}));
        b.addView(Ui.button(this,use==null?"Copy password":"Use this password",true,()->{try{if(value.getText().length()==0)value.setText(read.call().generate());if(use==null)copy(value.getText().toString());else{use.accept(value.getText().toString());d.dismiss();}}catch(Exception e){status.setText(e instanceof NumberFormatException?"Enter whole numbers for length and minimum counts.":e.getMessage());}}));
        b.addView(Ui.button(this,"Save these rules as my default",false,()->{try{GeneratorPreferences.save(this,read.call());status.setText("Default rules saved on this device.");}catch(Exception e){status.setText(e instanceof NumberFormatException?"Enter whole numbers for length and minimum counts.":e.getMessage());}}));d.setOnDismissListener(x->{value.setText("");dialogs.remove(d);});
    }
    private CheckBox check(LinearLayout body,String label,boolean enabled){CheckBox c=new CheckBox(this);c.setText(label);c.setChecked(enabled);body.addView(c);return c;}
    private void copy(String value){ClipboardManager c=(ClipboardManager)getSystemService(CLIPBOARD_SERVICE);ClipData data=ClipData.newPlainText("Lockvyn",value);if(Build.VERSION.SDK_INT>=33){PersistableBundle extras=new PersistableBundle();extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE,true);data.getDescription().setExtras(extras);}c.setPrimaryClip(data);clipboard=value;clipboardUntil=SystemClock.elapsedRealtime()+20000;handler.postDelayed(()->{if(SystemClock.elapsedRealtime()>=clipboardUntil)clearClipboard();},20000);toast("Copied. Clipboard clears in 20 seconds. Paste into the intended app.");}
    private void clearClipboard(){try{ClipboardManager c=(ClipboardManager)getSystemService(CLIPBOARD_SERVICE);ClipData d=c.getPrimaryClip();if(clipboard!=null&&d!=null&&d.getItemCount()>0&&clipboard.contentEquals(d.getItemAt(0).coerceToText(this)))c.clearPrimaryClip();clipboard=null;}catch(Exception ignored){}}
    private void devices(){syncHub();} // Preserve old navigation callbacks without duplicating screens.

    private void syncHub(){
        if(!engine.isOpen()||busy)return;
        LinearLayout b=Ui.column(this);
        final AlertDialog[] hub={null};
        boolean connected=false;String email="",last="";
        JSONObject local=null;
        try{
            local=new CloudSettingsStore(this).load(engine.snapshot().getString("vaultId"));
            if(local!=null){connected=true;email=local.optString("email");last=local.optString("lastSyncUtc");}
        }catch(Exception ignored){}finally{CloudSettingsStore.clear(local);}
        LinearLayout card=Ui.card(this,connected?Ui.GREEN:Ui.SOFT);
        card.addView(Ui.text(this,connected?"● Cloud connected":"○ Cloud not connected",18,Ui.INK,true));
        card.addView(Ui.text(this,connected?email+"\nAutomatic sync is enabled.":"Sign in once to keep the exact same vault synced across all your PCs and phones.",13,Ui.MUTED,false));
        if(connected)card.addView(Ui.text(this,last.isEmpty()?"Waiting for first sync.":"Last synced: "+last,12,Ui.MUTED,false));
        b.addView(card);
        b.addView(Ui.button(this,connected?"Cloud Sync · sync & 2FA":"Sign in & sync",true,()->{if(hub[0]!=null)hub[0].dismiss();cloud();}));
        LinearLayout advanced=Ui.column(this);advanced.setVisibility(View.GONE);
        advanced.addView(Ui.button(this,"Transfer over private Wi-Fi (offline)",false,()->{if(hub[0]!=null)hub[0].dismiss();showPairing(true);}));
        advanced.addView(Ui.text(this,"Optional local transfer when Internet is unavailable.",12,Ui.MUTED,false));
        b.addView(Ui.button(this,"Offline Wi-Fi transfer (optional) ▾",false,
            ()->advanced.setVisibility(advanced.getVisibility()==View.GONE?View.VISIBLE:View.GONE)));
        b.addView(advanced);
        hub[0]=dialog("Sync & Devices",b);
    }

    private void backupHub(){
        if(!engine.isOpen()||busy)return;
        LinearLayout b=Ui.column(this);
        b.addView(Ui.text(this,"Export a private encrypted backup to a location you control. Import safely merges a backup instead of silently overwriting your current vault.",14,Ui.MUTED,false));
        final AlertDialog[] hub={null};
        b.addView(Ui.button(this,"Export encrypted backup",true,()->{
            try{exportBytes=engine.export();startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/octet-stream")
                .addCategory(Intent.CATEGORY_OPENABLE).putExtra(Intent.EXTRA_TITLE,"Lockvyn.boshavault"),11);}
            catch(Exception e){Ui.error(this,e);}
        }));
        b.addView(Ui.button(this,"Import / restore encrypted backup",false,this::chooseImport));
        b.addView(Ui.button(this,"Recover automatic local backup",false,()->{if(hub[0]!=null)hub[0].dismiss();recoverAutomaticBackup();}));
        b.addView(Ui.text(this,"Save a copy away from this phone. A lost master passphrase cannot be recovered by support.",12,Ui.MUTED,false));
        hub[0]=dialog("Backup & Restore",b);
    }
    private void recoverAutomaticBackup(){
        if(!engine.isOpen()||busy)return;
        List<File> backups=VaultEngine.listAutomaticBackups(Store.vault(this));
        LinearLayout b=Ui.column(this);
        if(backups.isEmpty()){
            b.addView(Ui.text(this,"No automatic backups were found on this phone yet. Lockvyn automatically saves a local backup before syncing or switching vaults.",13,Ui.MUTED,false));
            dialog("Recover automatic backup",b);
            return;
        }
        b.addView(Ui.text(this,"Choose a saved automatic backup from this phone. Your current vault will also be backed up before restoring.",13,Ui.MUTED,false));
        java.text.SimpleDateFormat fmt=new java.text.SimpleDateFormat("yyyy-MM-dd HH:mm",Locale.US);
        List<String> labels=new ArrayList<>();
        for(File f:backups){
            String kind=f.getName().endsWith(".previous")?"Before last sync":f.getName().contains(".before-switch-")?"Before vault switch":"Before restore";
            labels.add(kind+" · "+fmt.format(new Date(f.lastModified())));
        }
        Spinner picker=new Spinner(this);
        picker.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,labels));
        b.addView(picker);
        EditText master=Ui.field(b,"Vault master passphrase","",true,1024);
        TextView status=Ui.text(this,"Ready.",13,Ui.MUTED,false);
        b.addView(status);
        final CloudSettingsStore store=new CloudSettingsStore(this);
        final int stamp=epoch;
        final CloudClient client=new CloudClient(()->{if(!active||stamp!=epoch||!engine.isOpen())throw new IOException("Cloud operation cancelled.");},getPackageVersion());
        AlertDialog d=dialog("Recover automatic backup",b);
        d.setOnDismissListener(x->{dialogs.remove(d);client.close();clearCloudFields(b);});
        b.addView(Ui.button(this,"Restore backup & replace cloud",true,()->{
            int idx=picker.getSelectedItemPosition();
            if(idx<0||idx>=backups.size())return;
            String pass=master.getText().toString();
            if(pass.isEmpty()){status.setText("Enter your vault master passphrase.");return;}
            File chosen=backups.get(idx);
            master.setText("");
            JSONObject oldProfile=null;
            try{oldProfile=store.load(engine.snapshot().getString("vaultId"));}catch(Exception ignored){}
            final JSONObject connectedProfile=oldProfile;
            if(connectedProfile!=null){
                cloudRefresh(client,connectedProfile,store,status,signedIn->{
                    int[] count={0};
                    cloudTask(status,()->{
                        try{
                            if(!active||stamp!=epoch||!engine.isOpen())throw new IOException("Cloud operation cancelled.");
                            count[0]=VaultEngine.restoreFromBackupFile(Store.vault(MainActivity.this),engine,chosen,pass,Store.device(MainActivity.this),true);
                            engine.open(pass);Biometrics.disable(MainActivity.this);
                            String newVaultId=engine.snapshot().getString("vaultId");
                            String slot=CloudSnapshot.accountVaultSlot(signedIn.owner);
                            String recoveryKey=CloudSnapshot.deriveAccountRecoveryKey(signedIn.owner,pass);
                            client.deleteVaultSlot(slot,signedIn);
                            JSONObject next=new JSONObject()
                                .put("version",1).put("ownerId",signedIn.owner).put("vaultId",newVaultId)
                                .put("vaultSlot",slot).put("deviceSlot",UUID.randomUUID().toString())
                                .put("recoveryKey",recoveryKey).put("refreshToken",signedIn.refresh)
                                .put("email",connectedProfile.optString("email","")).put("lastSyncUtc","").put("autoSync",true);
                            try{store.writePending(null);store.save(next);client.sync(engine,next,store,signedIn);}
                            finally{CloudSettingsStore.clear(next);}
                        }finally{CloudSettingsStore.clear(connectedProfile);}
                    },()->{
                        if(d.isShowing())d.dismiss();
                        showVault();
                        toast("Restored "+count[0]+" logins and replaced the cloud vault! On your PC, sign out & sign in and choose 'Use cloud vault (replace this PC)'.");
                    });
                });
            }else{
                int[] count={0};
                cloudTask(status,()->{
                    count[0]=VaultEngine.restoreFromBackupFile(Store.vault(MainActivity.this),engine,chosen,pass,Store.device(MainActivity.this),true);
                    engine.open(pass);Biometrics.disable(MainActivity.this);
                    store.forget();
                },()->{
                    if(d.isShowing())d.dismiss();
                    showVault();
                    toast("Restored "+count[0]+" logins locally! Open Sync → Sign in & sync and choose 'Keep THIS phone's vault (replace cloud)'.");
                });
            }
        }));
        b.addView(Ui.button(this,"Restore on this phone only (offline)",false,()->{
            int idx=picker.getSelectedItemPosition();
            if(idx<0||idx>=backups.size())return;
            String pass=master.getText().toString();
            if(pass.isEmpty()){status.setText("Enter your vault master passphrase.");return;}
            File chosen=backups.get(idx);
            master.setText("");
            int[] count={0};
            cloudTask(status,()->{
                count[0]=VaultEngine.restoreFromBackupFile(Store.vault(MainActivity.this),engine,chosen,pass,Store.device(MainActivity.this),false);
                engine.open(pass);Biometrics.disable(MainActivity.this);
                store.forget();
            },()->{
                if(d.isShowing())d.dismiss();
                showVault();
                toast("Restored "+count[0]+" logins on this phone (cloud disconnected).");
            });
        }));
    }

    private void cloudTask(TextView status,Work action,Runnable done){
        if(busy){toast("A vault operation is already running.");return;}
        status.setText("Working… Keep this window open.");String[] failure={null};
        task(()->{try{action.run();}catch(Exception e){String m=e.getMessage();failure[0]=e instanceof IOException?"Cloud could not be reached. Your local vault is preserved. Try again when connected.":(m==null||m.trim().isEmpty()?"Cloud operation failed. Please try again.":m);}},()->{if(failure[0]!=null)status.setText(failure[0]);else done.run();});
    }
    private static void clearCloudFields(android.view.View view){
        if(view instanceof EditText)((EditText)view).setText("");
        if(view instanceof android.view.ViewGroup){android.view.ViewGroup group=(android.view.ViewGroup)view;for(int i=0;i<group.getChildCount();i++)clearCloudFields(group.getChildAt(i));}
    }
    interface CloudSessionReady {void accept(CloudAuth.Session session);}
    private void rememberCloudSession(CloudAuth.Session session,JSONObject profile){
        if(profile==null||session==null||!session.hasSecondFactor())return;
        if(!session.owner.equals(profile.optString("ownerId")))return;
        long validSeconds=Math.min(900L,session.expiresUnix-System.currentTimeMillis()/1000L-45L);
        if(validSeconds<=0)return;
        autoSession=session;autoSessionSlot=profile.optString("vaultSlot");
        autoSessionUntil=SystemClock.elapsedRealtime()+validSeconds*1000L;
    }
    private void cloudAssure(CloudClient client,CloudAuth.Session session,JSONObject profile,CloudSettingsStore store,TextView status,boolean freshCode,CloudSessionReady ready){
        CloudAuth.Factors[] factors={null};
        cloudTask(status,()->factors[0]=client.auth.factors(session),()->{
            if(!factors[0].requiresChallenge(session)&&!freshCode){rememberCloudSession(session,profile);ready.accept(session);return;}
            if(factors[0].totp.isEmpty()){status.setText("This account requires an authenticator method this version cannot use.");return;}
            cloudVerify(client,session,profile,store,factors[0].totp,ready);
        });
    }
    private void cloudVerify(CloudClient client,CloudAuth.Session session,JSONObject profile,CloudSettingsStore store,List<CloudAuth.Factor> factors,CloudSessionReady ready){
            LinearLayout b=Ui.column(this);b.addView(Ui.text(this,"Copy the six-digit code from your authenticator and return within 90 seconds. Locking the phone closes this step.",13,Ui.MUTED,false));
            Spinner device=new Spinner(this);device.setAdapter(new ArrayAdapter<CloudAuth.Factor>(this,android.R.layout.simple_spinner_dropdown_item,factors));b.addView(device);
            EditText code=Ui.field(b,"Authenticator code","",true,6);code.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
            TextView result=Ui.text(this,"Ready.",13,Ui.MUTED,false);AlertDialog d=dialog("Verify cloud 2FA",b);authenticatorDialogs++;
            b.addView(Ui.button(this,"Verify & continue",true,()->{
                String digits=code.getText().toString().trim(),id=((CloudAuth.Factor)device.getSelectedItem()).id;code.setText("");CloudAuth.Session[] next={null};
                cloudTask(result,()->{next[0]=client.auth.verify(session,id,digits);if(profile!=null)client.saveSession(next[0],profile,store);},()->{
                    if(!d.isShowing())return;rememberCloudSession(next[0],profile);d.dismiss();ready.accept(next[0]);
                });
            }));
            b.addView(Ui.button(this,"Cancel",false,d::dismiss));b.addView(result);
            d.setOnDismissListener(x->{dialogs.remove(d);clearCloudFields(b);
                authenticatorDialogs=Math.max(0,authenticatorDialogs-1);
                if(authenticatorDialogs==0)authGraceUntil=0;
            });
    }
    private void cloudRefresh(CloudClient client,JSONObject profile,CloudSettingsStore store,TextView status,CloudSessionReady ready){
        // AAL2 is still verified server-side. Reuse only an unexpired in-memory
        // session for the same owner/vault during the current unlocked period.
        CloudAuth.Session cached=autoSession;
        if(cached!=null&&cached.hasSecondFactor()&&cached.usableForSeconds(45)&&
           SystemClock.elapsedRealtime()<autoSessionUntil &&
           cached.owner.equals(profile.optString("ownerId")) &&
           Objects.equals(autoSessionSlot,profile.optString("vaultSlot"))){
            ready.accept(cached);return;
        }
        CloudAuth.Session[] signedIn={null};
        cloudTask(status,()->signedIn[0]=client.refresh(profile,store),
            ()->cloudAssure(client,signedIn[0],profile,store,status,false,ready));
    }
    private void cloudSecurity(CloudClient client,CloudAuth.Session session,JSONObject profile,CloudSettingsStore store){
        LinearLayout b=Ui.column(this);TextView status=Ui.text(this,"Loading authenticators…",13,Ui.MUTED,false);b.addView(status);AlertDialog d=dialog("Cloud account security · 2FA",b);
        d.setOnDismissListener(x->{dialogs.remove(d);clearCloudFields(b);});CloudAuth.Factors[] factors={null};
        cloudTask(status,()->factors[0]=client.auth.factors(session),()->{
            if(!d.isShowing())return;
            b.addView(Ui.text(this,factors[0].hasVerified?"2FA is enabled for this cloud account.":"2FA is not enabled yet.",16,Ui.INK,true));
            b.addView(Ui.text(this,"Use a TOTP app such as Google Authenticator or Aegis. Back up your authenticator or add another one. Losing all authenticators locks cloud access; your offline vault still works.",13,Ui.MUTED,false));
            b.addView(Ui.text(this,"After switching to your authenticator, unlock Lockvyn and choose Finish setup to enter its current code.",12,Ui.MUTED,false));
            for(CloudAuth.Factor pending:factors[0].all)if(!pending.verified&&pending.type.equals("totp"))b.addView(Ui.button(this,"Finish setup · "+pending.name,false,()->cloudVerify(client,session,profile,store,Collections.singletonList(pending),verified->{if(!d.isShowing())return;d.dismiss();cloudSecurity(client,verified,profile,store);})));
            for(CloudAuth.Factor factor:factors[0].totp)b.addView(Ui.button(this,"Remove "+factor.name,false,()->{
                LinearLayout confirm=Ui.column(this);confirm.addView(Ui.text(this,"Remove this authenticator? Removing the last one turns off 2FA. A current authenticator code is required.",14,Ui.INK,false));AlertDialog question=dialog("Remove authenticator",confirm);
                confirm.addView(Ui.button(this,"Continue",true,()->{question.dismiss();cloudAssure(client,session,profile,store,status,true,verified->{
                    CloudAuth.Session[] next={null};cloudTask(status,()->{client.auth.unenroll(verified,factor.id);next[0]=client.refresh(profile,store);},()->{if(!d.isShowing())return;d.dismiss();cloudSecurity(client,next[0],profile,store);});
                });}));confirm.addView(Ui.button(this,"Cancel",false,question::dismiss));
            }));
            b.addView(Ui.button(this,factors[0].hasVerified?"Add another authenticator":"Enable 2FA",true,()->cloudAssure(client,session,profile,store,status,false,verified->{
                CloudAuth.Enrollment[] enrollment={null};cloudTask(status,()->enrollment[0]=client.auth.enroll(verified,profile.getString("email")),()->{
                    if(!d.isShowing()){enrollment[0].close();return;}cloudEnrollment(client,verified,enrollment[0],profile,store,()->{d.dismiss();cloudRefresh(client,profile,store,status,updated->cloudSecurity(client,updated,profile,store));});
                });
            })));
            b.addView(Ui.button(this,"Close",false,d::dismiss));status.setText("Ready.");
        });
    }
    private void cloudEnrollment(CloudClient client,CloudAuth.Session session,CloudAuth.Enrollment enrollment,JSONObject profile,CloudSettingsStore store,Runnable finished){
        LinearLayout b=Ui.column(this);b.addView(Ui.text(this,"Scan this QR in your authenticator, or enter the setup key manually. Account: "+profile.optString("email")+". Time based, 6 digits, 30 seconds.",13,Ui.MUTED,false));
        final android.graphics.Bitmap[] bitmap={null};android.widget.ImageView image=new android.widget.ImageView(this);
        try{
            com.google.zxing.common.BitMatrix bits=new com.google.zxing.MultiFormatWriter().encode(enrollment.uri,com.google.zxing.BarcodeFormat.QR_CODE,480,480);
            int[] pixels=new int[480*480];for(int y=0;y<480;y++)for(int x=0;x<480;x++)pixels[y*480+x]=bits.get(x,y)?0xff000000:0xffffffff;
            // The int[] overload creates an immutable bitmap, which cannot be erased on close.
            bitmap[0]=android.graphics.Bitmap.createBitmap(480,480,android.graphics.Bitmap.Config.ARGB_8888);bitmap[0].setPixels(pixels,0,480,0,0,480,480);Arrays.fill(pixels,0);image.setImageBitmap(bitmap[0]);
            LinearLayout.LayoutParams qr=new LinearLayout.LayoutParams(Ui.dp(this,240),Ui.dp(this,240));qr.gravity=android.view.Gravity.CENTER_HORIZONTAL;b.addView(image,qr);
        }catch(Exception e){b.addView(Ui.text(this,"QR could not be rendered. Use the setup key below.",12,Ui.MUTED,false));}
        EditText key=Ui.field(b,"Setup key · keep private",enrollment.secret,false,128);key.setKeyListener(null);key.setTextIsSelectable(true);
        EditText code=Ui.field(b,"Current authenticator code","",true,6);code.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        b.addView(Ui.text(this,"2FA becomes active only after verification. Save an encrypted authenticator backup before finishing.",12,Ui.MUTED,false));TextView status=Ui.text(this,"Ready.",13,Ui.MUTED,false);AlertDialog d=dialog("Set up Lockvyn 2FA",b);
        b.addView(Ui.button(this,"Verify code & enable",true,()->{
            String digits=code.getText().toString().trim();code.setText("");
            cloudTask(status,()->client.saveSession(client.auth.verify(session,enrollment.id,digits),profile,store),()->{if(!d.isShowing())return;d.dismiss();finished.run();});
        }));
        b.addView(Ui.button(this,"Cancel setup",false,()->cloudTask(status,()->client.auth.unenroll(session,enrollment.id),()->{if(d.isShowing())d.dismiss();})));
        b.addView(status);authenticatorDialogs++;
        d.setOnDismissListener(x->{dialogs.remove(d);clearCloudFields(b);
            authenticatorDialogs=Math.max(0,authenticatorDialogs-1);
            if(authenticatorDialogs==0)authGraceUntil=0;
            image.setImageDrawable(null);if(bitmap[0]!=null){bitmap[0].eraseColor(0);bitmap[0].recycle();bitmap[0]=null;}enrollment.close();
        });
    }
    private void cloud(){
        if(!engine.isOpen()||busy)return;
        // Retain in-memory AAL2 while unlocked to avoid repeated prompts.
        cloudOpen=true;
        final CloudSettingsStore store=new CloudSettingsStore(this);final int stamp=epoch;
        final CloudClient client=new CloudClient(()->{if(!active||stamp!=epoch||!engine.isOpen())throw new IOException("Cloud operation cancelled.");},getPackageVersion());
        JSONObject saved=null;String vaultId;
        try{vaultId=engine.snapshot().getString("vaultId");saved=store.load(vaultId);}catch(Exception e){
            LinearLayout b=Ui.column(this);b.addView(Ui.text(this,"Saved cloud settings could not be opened. Your local vault is available.",13,Ui.MUTED,false));AlertDialog d=dialog("Encrypted cloud sync",b);
            b.addView(Ui.button(this,"Forget local cloud settings",false,()->{try{store.forget();d.dismiss();cloud();}catch(Exception error){Ui.error(this,error);}}));d.setOnDismissListener(x->{dialogs.remove(d);cloudOpen=false;nextCloudCheck=0;});client.close();return;
        }
        final JSONObject profile=saved;final String localVaultId=vaultId;LinearLayout b=Ui.column(this);TextView status=Ui.text(this,"Ready. Your vault stays usable without Internet.",13,Ui.MUTED,false);
        AlertDialog d=dialog("Encrypted cloud sync",b);
        d.setOnDismissListener(x->{dialogs.remove(d);client.close();clearCloudFields(b);cloudOpen=false;nextCloudCheck=0;worker.execute(()->CloudSettingsStore.clear(profile));});
        if(profile!=null){
            b.addView(Ui.text(this,"Signed in as "+profile.optString("email")+". Every PC and phone on this account shares the exact same vault automatically.",13,Ui.MUTED,false));
            b.addView(Ui.text(this,profile.optString("lastSyncUtc").isEmpty()?"No successful sync yet.":"Last synced: "+profile.optString("lastSyncUtc"),12,Ui.MUTED,false));
            CheckBox auto=check(b,"Sync automatically on this device",profile.optBoolean("autoSync",true));auto.setOnCheckedChangeListener((button,enabled)->cloudTask(status,()->{synchronized(CloudClient.GATE){JSONObject latest=store.load(profile.getString("vaultId"));if(latest==null)throw new IOException("Cloud is disconnected on this device.");try{latest.put("autoSync",enabled);store.save(latest);profile.put("autoSync",enabled);}finally{CloudSettingsStore.clear(latest);}}},()->{status.setText(enabled?"Automatic sync is on.":"Automatic sync is paused on this device.");if(enabled)nextCloudCheck=0;}));
            b.addView(Ui.button(this,"Sync now",true,()->cloudRefresh(client,profile,store,status,signedIn->{int[] conflicts={0};cloudTask(status,()->conflicts[0]=client.sync(engine,profile,store,signedIn),()->{String listing=profile.optBoolean("deviceInventoryConsent",false)
                ?(profile.optString("deviceInventoryState").equals("visible")?" The app session is visible in your account list.":" Session listing will retry on the next successful sync.")
                :"";
                String canonicalSlot="";
                try{canonicalSlot=CloudSnapshot.accountVaultSlot(profile.optString("ownerId"));}catch(Exception ignored){}
                if(client.lastAccountVaultSlotCount>1&&!profile.optString("vaultSlot").equals(canonicalSlot)){
                    status.setText("Another device on this account uses a different cloud vault. Sign out and tap Sign in & sync to unify."+listing);
                }else{
                    status.setText("Synced successfully. "+conflicts[0]+" conflict copies kept."+listing);
                }
                renderList();});})));
            b.addView(Ui.button(this,"Two-factor authentication (2FA)",false,()->cloudRefresh(client,profile,store,status,signedIn->cloudSecurity(client,signedIn,profile,store))));
            b.addView(Ui.button(this,"Sign out",false,()->new AlertDialog.Builder(this).setTitle("Sign out of cloud sync?").setMessage("Keep your local vault on this phone and sign out of cloud sync? You can sign back in anytime with your email, cloud password, and master passphrase.").setNegativeButton("Cancel",null).setPositiveButton("Sign out",(x,y)->cloudTask(status,()->{
                try{
                    CloudAuth.Session s=client.refresh(profile,store);
                    client.signOut(s,store);
                }catch(Exception ignored){
                    store.forget();
                }
            },()->{d.dismiss();toast("Signed out of cloud sync. Local vault unchanged.");})).show()));
            LinearLayout moreOptions=Ui.column(this);moreOptions.setVisibility(View.GONE);
            b.addView(Ui.button(this,"More & privacy options ▾",false,()->moreOptions.setVisibility(
                moreOptions.getVisibility()==View.GONE?View.VISIBLE:View.GONE)));
            b.addView(moreOptions);
            moreOptions.addView(Ui.text(this,"Optional analytics is off until you choose it. No vault data, email, device ID, IP address, or raw errors are sent. Turning it off deletes stored analytics events.",12,Ui.MUTED,false));
            CheckBox analytics=check(moreOptions,"Share privacy-safe analytics for this cloud account",profile.optBoolean("analyticsConsent",false));
            analytics.setContentDescription("Optional account analytics, off by default. Opting out deletes analytics events.");
            final boolean[] changingAnalytics={false};
            analytics.setOnCheckedChangeListener((button,enabled)->{
                if(changingAnalytics[0])return;
                changingAnalytics[0]=true;analytics.setChecked(!enabled);changingAnalytics[0]=false;
                String message=enabled
                    ?"Opt in to daily app version, detected update transitions, sync outcomes, coarse transfer-size buckets, and signup day while opted in? Reports hide groups below five. No vault content, email, device ID, IP address, or raw errors are sent."
                    :"Opt out and delete this account's stored analytics events now? Cloud sync and your offline vault remain available.";
                new AlertDialog.Builder(this).setTitle(enabled?"Enable privacy analytics":"Delete analytics and opt out")
                    .setMessage(message).setNegativeButton("Cancel",(dialog,which)->{})
                    .setPositiveButton(enabled?"Enable":"Opt out",(dialog,which)->cloudRefresh(client,profile,store,status,signedIn->cloudTask(status,()->{
                        if(!signedIn.owner.equals(profile.getString("ownerId")))throw new IOException("Cloud account changed.");
                        if(client.setAnalyticsConsent(signedIn,enabled)!=enabled)throw new IOException("Cloud did not confirm the privacy choice.");
                        if(enabled)try{client.recordAnalyticsEvent(signedIn,"app_active",null,null);}catch(Exception ignored){}
                        synchronized(CloudClient.GATE){
                            JSONObject latest=store.load(profile.getString("vaultId"));
                            if(latest==null)throw new IOException("Cloud is disconnected on this device.");
                            try{latest.put("analyticsConsent",enabled);store.save(latest);profile.put("analyticsConsent",enabled);}
                            finally{CloudSettingsStore.clear(latest);}
                        }
                    },()->{
                        changingAnalytics[0]=true;analytics.setChecked(enabled);changingAnalytics[0]=false;
                        status.setText(enabled?"Privacy analytics enabled; you can opt out here at any time.":"Opted out. Stored analytics events were deleted; cloud sync and your offline vault remain available.");
                    })))
                    .show();
            });
            moreOptions.addView(Ui.button(this,"Refresh privacy choice",false,()->cloudRefresh(client,profile,store,status,signedIn->cloudTask(status,()->{
                boolean enabled=client.analyticsConsent(signedIn);
                synchronized(CloudClient.GATE){
                    JSONObject latest=store.load(profile.getString("vaultId"));
                    if(latest==null)throw new IOException("Cloud is disconnected on this device.");
                    try{latest.put("analyticsConsent",enabled);store.save(latest);profile.put("analyticsConsent",enabled);}
                    finally{CloudSettingsStore.clear(latest);}
                }
            },()->{
                changingAnalytics[0]=true;analytics.setChecked(profile.optBoolean("analyticsConsent",false));changingAnalytics[0]=false;
                status.setText(profile.optBoolean("analyticsConsent",false)?"Privacy analytics is enabled for this account.":"Privacy analytics is off for this account.");
            }))));
            moreOptions.addView(Ui.text(this,"Optional session list: if enabled, your account can show this signed-in app session, its platform/version, and the last successful sync.",12,Ui.MUTED,false));
            CheckBox inventory=check(moreOptions,"Show this app session in my cloud session list",profile.optBoolean("deviceInventoryConsent",false));
            inventory.setContentDescription("Optional: show this signed-in Android app session in the cloud account session list");
            final boolean[] changingInventory={false};
            inventory.setOnCheckedChangeListener((button,enabled)->{
                if(changingInventory[0])return;
                changingInventory[0]=true;inventory.setChecked(!enabled);changingInventory[0]=false;
                String message=enabled
                    ?"This shares only an app-session label, Android and software versions, and server-recorded sync time with your cloud account's device list. It does not prove physical hardware identity. Continue?"
                    :"Remove this app session's metadata from the account list? Cloud sync and offline vault data remain available.";
                new AlertDialog.Builder(this).setTitle(enabled?"Show app session":"Remove app session")
                    .setMessage(message).setNegativeButton("Cancel",(dialog,which)->{})
                    .setPositiveButton(enabled?"Enable":"Remove",(dialog,which)->cloudRefresh(client,profile,store,status,signedIn->cloudTask(status,()->{
                        if(!signedIn.owner.equals(profile.getString("ownerId")))throw new IOException("Cloud account changed. Reconnect before changing session visibility.");
                        synchronized(CloudClient.GATE){
                            JSONObject latest=store.load(profile.getString("vaultId"));
                            if(latest==null)throw new IOException("Cloud is disconnected on this device.");
                            try{
                                if(enabled){
                                    String version="unknown";
                                    try{version=AndroidUpdater.installed(this).versionName;}catch(Exception ignored){}
                                    if(version==null||version.trim().isEmpty())version="unknown";
                                    latest.put("deviceInventoryConsent",true)
                                        .put("deviceInventoryPlatform","android")
                                        .put("deviceInventoryOsVersion",Build.VERSION.RELEASE==null?"unknown":Build.VERSION.RELEASE)
                                        .put("deviceInventoryAppVersion",version)
                                        .put("deviceInventoryDisplayName","Android app session");
                                    profile.put("deviceInventoryConsent",true)
                                        .put("deviceInventoryPlatform","android")
                                        .put("deviceInventoryOsVersion",Build.VERSION.RELEASE==null?"unknown":Build.VERSION.RELEASE)
                                        .put("deviceInventoryAppVersion",version)
                                        .put("deviceInventoryDisplayName","Android app session");
                                }else{
                                    client.unregisterDeviceInventory(signedIn);
                                    latest.put("deviceInventoryConsent",false);
                                    latest.remove("deviceRegistryId");latest.remove("deviceInventoryState");
                                    profile.put("deviceInventoryConsent",false);
                                    profile.remove("deviceRegistryId");profile.remove("deviceInventoryState");
                                }
                                store.save(latest);
                            }finally{CloudSettingsStore.clear(latest);}
                        }
                    },()->{
                        changingInventory[0]=true;inventory.setChecked(enabled);changingInventory[0]=false;
                        status.setText(enabled
                            ?"This signed-in app session will appear after its next successful cloud sync."
                            :"Session metadata removed. Cloud sync and offline vault data remain available.");
                        if(enabled)nextCloudCheck=0;
                    })))
                    .show();
            });
            moreOptions.addView(Ui.button(this,"Support tickets",false,()->supportTickets(client,profile,store,status)));
            moreOptions.addView(Ui.button(this,"Copy legacy recovery code · keep private",false,()->{try{copy(CloudSnapshot.pairing(profile));status.setText("Permanent cloud recovery key copied; keep private. The clipboard clears in 20 seconds.");}catch(Exception e){Ui.error(this,e);}}));
            moreOptions.addView(Ui.button(this,"Forget local cloud settings (offline)",false,()->new AlertDialog.Builder(this).setTitle("Forget cloud settings?").setMessage("This forgets your saved sign-in on this phone without contacting the server. Your local vault is kept.").setNegativeButton("Cancel",null).setPositiveButton("Forget",(x,y)->cloudTask(status,store::forget,()->{d.dismiss();toast("Local settings forgotten. Local vault unchanged.");})).show()));
        }else{
            b.addView(Ui.text(this,"Sign in once with your cloud account. Every PC and phone signed into the same account automatically shares the exact same vault.",13,Ui.MUTED,false));
            EditText email=Ui.field(b,"Cloud account email","",false,320),password=Ui.field(b,"Cloud account password (16+ characters)","",true,1024);
            email.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
            LinearLayout accountAdvanced=Ui.column(this);accountAdvanced.setVisibility(View.GONE);
            EditText code=Ui.field(accountAdvanced,"Legacy cloud recovery code (BVCLOUD1:…)","",true,1024);
            EditText confirmation=Ui.field(accountAdvanced,"Email confirmation code (from your inbox)","",true,10);confirmation.setInputType(InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD);
            b.addView(Ui.button(this,"Sign in & sync",true,()->{
                String address=email.getText().toString().trim(),secret=password.getText().toString();
                if(address.isEmpty()||secret.isEmpty()){status.setText("Enter your cloud email and cloud password.");return;}
                password.setText("");
                CloudAuth.Session[] session={null};
                cloudTask(status,()->session[0]=client.signIn(address,secret),()->cloudAssure(client,session[0],null,store,status,false,signedIn->{
                    if(!d.isShowing())return;
                    LinearLayout mb=Ui.column(this);
                    mb.addView(Ui.text(this,"Enter your vault master passphrase to link this phone to your cloud vault. It stays on this device and is never sent to the server.",13,Ui.MUTED,false));
                    EditText master=Ui.field(mb,"Vault master passphrase","",true,1024);
                    TextView mStatus=Ui.text(this,"Ready.",12,Ui.MUTED,false);
                    mb.addView(mStatus);
                    AlertDialog md=dialog("Confirm vault master passphrase",mb);
                    md.setOnDismissListener(mx->{dialogs.remove(md);clearCloudFields(mb);});
                    mb.addView(Ui.button(this,"Sync vault",true,()->{
                        String masterPass=master.getText().toString();
                        if(masterPass.isEmpty()){mStatus.setText("Enter your vault master passphrase.");return;}
                        master.setText("");
                        boolean[] has2Fa={true};
                        boolean[] needsChoice={false};
                        String[] summary={"Connected! All devices on this account now share the exact same vault."};
                        String[] finalVaultId={localVaultId};
                        String[] slotHolder={""};
                        String[] keyHolder={""};
                        Object[] remoteHolder={null};
                        cloudTask(mStatus,()->{
                            if(!active||stamp!=epoch||!engine.isOpen())throw new IOException("Cloud operation cancelled.");
                            String slot=CloudSnapshot.accountVaultSlot(signedIn.owner);
                            String recoveryKey=CloudSnapshot.deriveAccountRecoveryKey(signedIn.owner,masterPass);
                            slotHolder[0]=slot;keyHolder[0]=recoveryKey;
                            List<byte[]> remote=client.fetchVaultSnapshots(slot,recoveryKey,null,signedIn);
                            if(remote.isEmpty()){
                                engine.verifyPassword(masterPass);
                                JSONObject next=new JSONObject()
                                    .put("version",1).put("ownerId",signedIn.owner).put("vaultId",localVaultId)
                                    .put("vaultSlot",slot).put("deviceSlot",UUID.randomUUID().toString())
                                    .put("recoveryKey",recoveryKey).put("refreshToken",signedIn.refresh)
                                    .put("email",address).put("lastSyncUtc","").put("autoSync",true);
                                try{store.writePending(null);store.save(next);client.sync(engine,next,store,signedIn);}
                                finally{CloudSettingsStore.clear(next);}
                            }else{
                                String remoteVaultId=VaultEngine.parse(remote.get(0)).getString("vaultId");
                                finalVaultId[0]=remoteVaultId;
                                if(remoteVaultId.equals(localVaultId)){
                                    try{
                                        engine.mergeCloud(remote);
                                        JSONObject next=new JSONObject()
                                            .put("version",1).put("ownerId",signedIn.owner).put("vaultId",localVaultId)
                                            .put("vaultSlot",slot).put("deviceSlot",UUID.randomUUID().toString())
                                            .put("recoveryKey",recoveryKey).put("refreshToken",signedIn.refresh)
                                            .put("email",address).put("lastSyncUtc","").put("autoSync",true);
                                        try{store.writePending(null);store.save(next);client.sync(engine,next,store,signedIn);}
                                        finally{CloudSettingsStore.clear(next);}
                                    }finally{for(byte[] s:remote)Arrays.fill(s,(byte)0);}
                                }else{
                                    remoteHolder[0]=remote;
                                    needsChoice[0]=true;
                                }
                            }
                            try{has2Fa[0]=client.auth.factors(signedIn).hasVerified;}catch(Exception ignored){}
                        },()->{
                            if(!needsChoice[0]){
                                if(md.isShowing())md.dismiss();
                                if(d.isShowing())d.dismiss();
                                showVault();
                                toast(summary[0]);
                                if(!has2Fa[0])offer2FaSetup(signedIn,finalVaultId[0]);
                                return;
                            }
                            @SuppressWarnings("unchecked") List<byte[]> pendingRemote=(List<byte[]>)remoteHolder[0];
                            LinearLayout cb=Ui.column(this);
                            int localCount=0;
                            try{JSONArray arr=engine.snapshot().getJSONArray("entries");for(int i=0;i<arr.length();i++)if(!arr.getJSONObject(i).optBoolean("deleted",false)&&!arr.getJSONObject(i).optBoolean("purged",false))localCount++;}catch(Exception ignored){}
                            cb.addView(Ui.text(this,"Your cloud account already has a vault from another device, and this phone has a different local vault ("+localCount+" logins).\n\nChoose which vault should be used on all devices. Your old local vault is always backed up first.",13,Ui.MUTED,false));
                            TextView cStatus=Ui.text(this,"Ready.",12,Ui.MUTED,false);
                            cb.addView(cStatus);
                            AlertDialog cd=dialog("Choose which vault to keep",cb);
                            boolean[] resolved={false};
                            cd.setOnDismissListener(cx->{dialogs.remove(cd);if(!resolved[0]&&pendingRemote!=null)for(byte[] s:pendingRemote)Arrays.fill(s,(byte)0);});
                            // 0 = Use cloud vault (replace this phone), 1 = Use cloud vault & merge local, 2 = Keep THIS phone (replace cloud)
                            for(int mode=0;mode<3;mode++){
                                final int chosenMode=mode;
                                String label=mode==0?"Use cloud vault (replace this phone)":mode==1?"Use cloud vault & merge local logins":"Keep THIS phone's vault (replace cloud)";
                                cb.addView(Ui.button(this,label,mode==0,()->{
                                    String[] doneMsg={"Synced! All devices now share the exact same vault."};
                                    cloudTask(cStatus,()->{
                                        try{
                                            if(!active||stamp!=epoch||!engine.isOpen())throw new IOException("Cloud operation cancelled.");
                                            String targetVaultId=finalVaultId[0];
                                            if(chosenMode==2){
                                                engine.rotateVaultIdentity(masterPass);
                                                targetVaultId=engine.snapshot().getString("vaultId");
                                                finalVaultId[0]=targetVaultId;
                                                client.deleteVaultSlot(slotHolder[0],signedIn);
                                                doneMsg[0]="Cloud vault replaced with this phone's vault!";
                                            }else{
                                                boolean mergeLocal=(chosenMode==1);
                                                int imported=VaultEngine.switchToUnifiedCloudVault(Store.vault(MainActivity.this),engine,pendingRemote,masterPass,Store.device(MainActivity.this),mergeLocal);
                                                engine.open(masterPass);Biometrics.disable(MainActivity.this);
                                                doneMsg[0]=mergeLocal
                                                    ?("Synced with cloud vault!"+(imported>0?" "+imported+" local login(s) merged.":"")+" Previous local vault backed up.")
                                                    :"Replaced with cloud vault! Previous local vault backed up.";
                                            }
                                            JSONObject next=new JSONObject()
                                                .put("version",1).put("ownerId",signedIn.owner).put("vaultId",targetVaultId)
                                                .put("vaultSlot",slotHolder[0]).put("deviceSlot",UUID.randomUUID().toString())
                                                .put("recoveryKey",keyHolder[0]).put("refreshToken",signedIn.refresh)
                                                .put("email",address).put("lastSyncUtc","").put("autoSync",true);
                                            try{store.writePending(null);store.save(next);client.sync(engine,next,store,signedIn);}
                                            finally{CloudSettingsStore.clear(next);}
                                        }finally{
                                            resolved[0]=true;
                                            if(pendingRemote!=null)for(byte[] s:pendingRemote)Arrays.fill(s,(byte)0);
                                        }
                                    },()->{
                                        if(cd.isShowing())cd.dismiss();
                                        if(md.isShowing())md.dismiss();
                                        if(d.isShowing())d.dismiss();
                                        showVault();
                                        toast(doneMsg[0]);
                                        if(!has2Fa[0])offer2FaSetup(signedIn,finalVaultId[0]);
                                    });
                                }));
                            }
                        });
                    }));
                }));
            }));
            b.addView(Ui.button(this,"Create cloud account",false,()->{
                String secret=password.getText().toString(),address=email.getText().toString().trim();password.setText("");
                cloudTask(status,()->client.signUp(address,secret),()->{
                    accountAdvanced.setVisibility(View.VISIBLE);
                    status.setText("Account created! Check your email for the confirmation link or code, confirm below, then tap Sign in & sync.");
                });
            }));
            accountAdvanced.addView(Ui.button(this,"Confirm email code",false,()->{String digits=confirmation.getText().toString().trim(),address=email.getText().toString().trim();confirmation.setText("");cloudTask(status,()->client.auth.verifyEmail(address,digits),()->status.setText("Email confirmed! Enter your cloud password above and tap Sign in & sync."));}));
            accountAdvanced.addView(Ui.button(this,"Resend confirmation email",false,()->{String address=email.getText().toString().trim();cloudTask(status,()->client.resendConfirmation(address),()->status.setText("If the account is awaiting confirmation, check your email including Spam. Wait at least 60 seconds before requesting another message."));}));
            accountAdvanced.addView(Ui.button(this,"Join with legacy recovery code",false,()->{
                String address=email.getText().toString().trim(),secret=password.getText().toString(),pairingCode=code.getText().toString().trim();password.setText("");code.setText("");
                CloudAuth.Session[] session={null};cloudTask(status,()->session[0]=client.signIn(address,secret),()->cloudAssure(client,session[0],null,store,status,false,signedIn->cloudTask(status,()->{
                    if(!active||stamp!=epoch)throw new IOException("Cloud operation cancelled.");
                    JSONObject pairing=CloudSnapshot.pairing(pairingCode,localVaultId,signedIn.owner);
                    JSONObject next=new JSONObject().put("version",1).put("ownerId",signedIn.owner).put("vaultId",localVaultId).put("vaultSlot",pairing.getString("vaultSlot")).put("deviceSlot",UUID.randomUUID().toString()).put("recoveryKey",pairing.getString("recoveryKey")).put("refreshToken",signedIn.refresh).put("email",address).put("lastSyncUtc","").put("autoSync",true);
                    try{store.writePending(null);store.save(next);client.sync(engine,next,store,signedIn);}finally{CloudSettingsStore.clear(next);}
                },()->{d.dismiss();cloud();})));
            }));
            b.addView(Ui.button(this,"Email verification & legacy recovery ▾",false,()->
                accountAdvanced.setVisibility(accountAdvanced.getVisibility()==View.GONE?View.VISIBLE:View.GONE)));
            b.addView(accountAdvanced);
        }
        Ui.gap(b,12);b.addView(status);
    }
    private void offer2FaSetup(CloudAuth.Session signedIn,String vaultId){
        if(!active||!engine.isOpen())return;
        new AlertDialog.Builder(this)
            .setTitle("Protect your account with 2FA?")
            .setMessage("Your vault is now synced, but two-factor authentication (2FA) is not turned on yet.\n\nWe recommend enabling 2FA now so nobody can sign into your account with just a password.")
            .setNegativeButton("Later",null)
            .setPositiveButton("Enable 2FA now",(x,y)->{
                CloudSettingsStore store=new CloudSettingsStore(this);
                int stamp=epoch;
                CloudClient client=new CloudClient(()->{if(!active||stamp!=epoch||!engine.isOpen())throw new IOException("Cloud operation cancelled.");},getPackageVersion());
                try{
                    JSONObject profile=store.load(vaultId);
                    if(profile!=null)cloudSecurity(client,signedIn,profile,store);
                    else client.close();
                }catch(Exception e){client.close();Ui.error(this,e);}
            }).show();
    }
    private void signInToCloudVault(){
        if(busy)return;
        if(Store.vault(this).exists()){toast("A vault already exists on this phone. Unlock it, then open Sync → Sign in & sync.");return;}
        int stamp=epoch;CloudSettingsStore store=new CloudSettingsStore(this);
        CloudClient client=new CloudClient(()->{if(!active||stamp!=epoch)throw new IOException("Cloud operation cancelled.");},getPackageVersion());
        LinearLayout b=Ui.column(this);
        b.addView(Ui.text(this,"Sign in with your cloud account and enter your vault master passphrase. Your synced vault downloads and unlocks automatically — no other device needed.",13,Ui.MUTED,false));
        EditText email=Ui.field(b,"Cloud account email","",false,320),
            account=Ui.field(b,"Cloud account password","",true,1024),
            master=Ui.field(b,"Vault master passphrase","",true,1024);
        email.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        TextView status=Ui.text(this,"Ready.",13,Ui.MUTED,false);b.addView(status);
        AlertDialog d=dialog("Sign in to cloud vault",b);
        d.setOnDismissListener(x->{dialogs.remove(d);client.close();clearCloudFields(b);});
        b.addView(Ui.button(this,"Sign in & restore vault",true,()->{
            String address=email.getText().toString().trim(),secret=account.getText().toString(),passphrase=master.getText().toString();
            if(address.isEmpty()||secret.isEmpty()||passphrase.isEmpty()){status.setText("Enter your cloud email, cloud password, and vault master passphrase.");return;}
            account.setText("");master.setText("");
            CloudAuth.Session[] session={null};
            cloudTask(status,()->session[0]=client.signIn(address,secret),()->cloudAssure(client,session[0],null,store,status,false,verified->{
                boolean[] has2Fa={true};
                String[] restoredVaultId={""};
                cloudTask(status,()->{
                    if(!active||stamp!=epoch)throw new IOException("Cloud operation cancelled.");
                    if(Store.vault(MainActivity.this).exists())throw new IOException("A vault was created on this phone. No data was replaced.");
                    String slot=CloudSnapshot.accountVaultSlot(verified.owner);
                    String recoveryKey=CloudSnapshot.deriveAccountRecoveryKey(verified.owner,passphrase);
                    List<byte[]> snapshots=client.fetchVaultSnapshots(slot,recoveryKey,null,verified);
                    if(snapshots.isEmpty())throw new Exception("No cloud vault was found for this account yet. Sign in on a device that has your vault first, or check your master passphrase.");
                    try{
                        restoredVaultId[0]=VaultEngine.parse(snapshots.get(0)).getString("vaultId");
                        VaultEngine.importNew(Store.vault(MainActivity.this),snapshots.get(0),passphrase,Store.device(MainActivity.this));
                        engine.open(passphrase);engine.revokeTrust();
                        if(snapshots.size()>1)engine.mergeCloud(snapshots.subList(1,snapshots.size()));
                        JSONObject profile=new JSONObject()
                            .put("version",1).put("ownerId",verified.owner).put("vaultId",restoredVaultId[0])
                            .put("vaultSlot",slot).put("deviceSlot",UUID.randomUUID().toString())
                            .put("recoveryKey",recoveryKey).put("refreshToken",verified.refresh)
                            .put("email",address).put("lastSyncUtc","").put("autoSync",true);
                        try{store.writePending(null);store.save(profile);client.sync(engine,profile,store,verified);}
                        finally{CloudSettingsStore.clear(profile);}
                        try{has2Fa[0]=client.auth.factors(verified).hasVerified;}catch(Exception ignored){}
                    }finally{for(byte[] s:snapshots)Arrays.fill(s,(byte)0);}
                },()->{
                    if(d.isShowing())d.dismiss();
                    showVault();
                    toast("Cloud vault restored! Automatic sync is enabled.");
                    if(!has2Fa[0]&&!restoredVaultId[0].isEmpty())offer2FaSetup(verified,restoredVaultId[0]);
                });
            }));
        }));
        b.addView(Ui.button(this,"Restore with legacy recovery code (advanced)",false,()->{d.dismiss();joinCloud("");}));
    }
    /** Approver mode on Android: any connected phone can approve another Windows PC or Android phone. */
    private void approveNewDevice(){
        if(!engine.isOpen()||busy)return;
        CloudSettingsStore store=new CloudSettingsStore(this);
        final JSONObject profile;
        try{
            profile=store.load(engine.snapshot().getString("vaultId"));
            if(profile==null){toast("Connect cloud sync on this phone first.");return;}
        }catch(Exception e){Ui.error(this,e);return;}
        int stamp=epoch;cloudOpen=true;
        CloudClient client=new CloudClient(()->{if(!active||stamp!=epoch||!engine.isOpen())throw new IOException("Pairing was interrupted.");},getPackageVersion());
        LinearLayout b=Ui.column(this);
        b.addView(Ui.text(this,"• Another Windows PC or phone: choose Connect to another device and sign in — it finds this phone automatically.\n• Or scan this temporary QR on another phone.\nAll your PCs and phones stay signed in and synced at the same time.",13,Ui.MUTED,false));
        final android.graphics.Bitmap[] bitmap={null};
        android.widget.ImageView qrView=new android.widget.ImageView(this);
        qrView.setVisibility(View.GONE);
        LinearLayout.LayoutParams qrParams=new LinearLayout.LayoutParams(Ui.dp(this,220),Ui.dp(this,220));
        qrParams.gravity=Gravity.CENTER_HORIZONTAL;
        b.addView(qrView,qrParams);
        final String[] inviteCode={""};
        Button copyBtn=Ui.button(this,"Copy temporary pairing code (optional)",false,()->{
            if(!inviteCode[0].isEmpty()){copy(inviteCode[0]);}
        });
        copyBtn.setVisibility(View.GONE);
        b.addView(copyBtn);
        b.addView(Ui.text(this,"This QR and code contain only a temporary public key — NOT your permanent vault recovery key. Expires in two minutes.",12,Ui.MUTED,false));
        TextView sasText=Ui.text(this,"••• •••",28,Ui.INK,true);
        sasText.setGravity(Gravity.CENTER);b.addView(sasText);
        CheckBox confirm=check(b,"I checked that all six digits match the number on my other device.",false);
        TextView status=Ui.text(this,"Starting secure pairing session…",13,Ui.MUTED,false);
        b.addView(status);
        final DevicePairing[] host={null};
        final CloudAuth.Session[] signed={null};
        final String[] joinedKey={null};
        final boolean[] approved={false},closed={false};
        final Button[] approveBtn={null};
        final Runnable[] poll={null};
        Runnable hideInvite=()->{
            qrView.setVisibility(View.GONE);
            copyBtn.setVisibility(View.GONE);
        };
        approveBtn[0]=Ui.button(this,"Approve this device",true,()->{
            if(approved[0]||joinedKey[0]==null||host[0]==null||signed[0]==null)return;
            if(!confirm.isChecked()){status.setText("Compare both displayed numbers before approving. Never approve a mismatched code.");return;}
            approveBtn[0].setEnabled(false);
            cloudTask(status,()->{
                JSONObject fresh=client.pairingRead(host[0],signed[0]);
                if(!fresh.getString("state").equals("requested")||!fresh.getString("joiner_public_key").equals(joinedKey[0]))
                    throw new Exception("The pairing request changed. Restart pairing.");
                String sealed=host[0].seal(CloudSnapshot.pairing(profile),joinedKey[0]);
                client.pairingApprove(host[0],signed[0],joinedKey[0],sealed);
                approved[0]=true;
            },()->{
                hideInvite.run();
                status.setText("Approved. Waiting for your other device to finish connecting…");
                if(poll[0]!=null)handler.postDelayed(poll[0],2000);
            });
        });
        approveBtn[0].setEnabled(false);
        b.addView(approveBtn[0]);
        AlertDialog d=dialog("Add new device · PC or phone",b);
        b.addView(Ui.button(this,"Close",false,d::dismiss));
        poll[0]=new Runnable(){public void run(){
            if(closed[0]||!d.isShowing()||host[0]==null||signed[0]==null)return;
            if(System.currentTimeMillis()/1000>=host[0].expiresUnix){
                approveBtn[0].setEnabled(false);hideInvite.run();
                status.setText(approved[0]?"Pairing window expired. Check your other device for completion.":"Pairing expired. Close and tap Add new device again.");
                return;
            }
            if(busy){handler.postDelayed(this,1500);return;}
            JSONObject[] row={null};
            cloudTask(status,()->row[0]=client.pairingRead(host[0],signed[0]),()->{
                if(closed[0]||!d.isShowing()||row[0]==null)return;
                try{
                    String state=row[0].getString("state");
                    if(state.equals("waiting")){
                        status.setText("Waiting for your other PC or phone to connect…");
                    }else if(state.equals("requested")&&!approved[0]){
                        String reqKey=row[0].getString("joiner_public_key");
                        if(joinedKey[0]!=null&&!joinedKey[0].equals(reqKey))
                            throw new Exception("The requesting device changed. Restart pairing.");
                        joinedKey[0]=reqKey;
                        String digits=host[0].securityCode(reqKey);
                        sasText.setText(digits.substring(0,3)+" "+digits.substring(3));
                        approveBtn[0].setEnabled(true);
                        status.setText("Compare these six digits with your other device. Approve ONLY when they match.");
                    }else if(state.equals("approved")){
                        status.setText("Approved. Waiting for your other device to finish connecting…");
                    }else if(state.equals("completed")){
                        approveBtn[0].setEnabled(false);hideInvite.run();
                        status.setText("Device connected! All your devices now stay signed in and synced automatically.");
                        return;
                    }else if(state.equals("cancelled")){
                        approveBtn[0].setEnabled(false);hideInvite.run();
                        status.setText("Pairing cancelled.");
                        return;
                    }
                    handler.postDelayed(poll[0],2000);
                }catch(Exception err){approveBtn[0].setEnabled(false);status.setText(err.getMessage());}
            });
        }};
        d.setOnDismissListener(x->{
            closed[0]=true;dialogs.remove(d);clearCloudFields(b);
            qrView.setImageDrawable(null);
            if(bitmap[0]!=null){bitmap[0].eraseColor(0);bitmap[0].recycle();bitmap[0]=null;}
            final DevicePairing activeHost=host[0];final CloudAuth.Session activeSession=signed[0];
            if(!approved[0]&&activeHost!=null&&activeSession!=null){
                String sid=activeHost.sessionId;
                cloudWorker.execute(()->{
                    try(CloudClient cleanup=new CloudClient(()->{},getPackageVersion())){cleanup.pairingCancel(sid,activeSession);}
                    catch(Exception ignored){}
                });
            }
            if(activeHost!=null)activeHost.close();
            client.close();CloudSettingsStore.clear(profile);
            cloudOpen=false;nextCloudCheck=0;
        });
        cloudRefresh(client,profile,store,status,verified->{
            if(closed[0]||!d.isShowing())return;
            signed[0]=verified;
            cloudTask(status,()->{
                host[0]=DevicePairing.create();
                client.pairingCreate(host[0],verified);
                inviteCode[0]=host[0].invitation();
            },()->{
                if(closed[0]||!d.isShowing())return;
                try{
                    com.google.zxing.common.BitMatrix bits=new com.google.zxing.MultiFormatWriter().encode(inviteCode[0],com.google.zxing.BarcodeFormat.QR_CODE,440,440);
                    int[] pixels=new int[440*440];for(int y=0;y<440;y++)for(int x=0;x<440;x++)pixels[y*440+x]=bits.get(x,y)?0xff000000:0xffffffff;
                    bitmap[0]=android.graphics.Bitmap.createBitmap(440,440,android.graphics.Bitmap.Config.ARGB_8888);
                    bitmap[0].setPixels(pixels,0,440,0,0,440,440);Arrays.fill(pixels,0);
                    qrView.setImageBitmap(bitmap[0]);qrView.setVisibility(View.VISIBLE);
                    copyBtn.setVisibility(View.VISIBLE);
                }catch(Exception ignored){copyBtn.setVisibility(View.VISIBLE);}
                status.setText("Waiting for your other PC or phone to connect…");
                handler.postDelayed(poll[0],2000);
            });
        });
    }
    /** Guided, authenticated, user-approved pairing from ANY connected PC or phone (auto-discovery or QR). */
    private void connectToPc(String invitation){
        if(busy)return;
        boolean existing=Store.vault(this).exists();
        if(existing&&!engine.isOpen()){scannedSecure=invitation.isEmpty()?null:invitation;toast("Unlock the existing vault first, then connect from Sync.");return;}
        final DevicePairing[] peer={null};
        if(!invitation.isEmpty()){
            try{peer[0]=new DevicePairing(invitation);}catch(Exception error){Ui.error(this,error);return;}
        }
        LinearLayout b=Ui.column(this);
        b.addView(Ui.text(this,peer[0]!=null
            ?"Secure QR scanned. Sign in using the SAME cloud account as your other device. Compare the six digits to approve."
            :"1. On your already connected PC or phone open Sync & Devices → Add new device.\n2. Sign in below — this phone finds it automatically (no QR needed), or tap Scan QR below.",13,peer[0]!=null?Ui.PURPLE:Ui.MUTED,peer[0]!=null));
        EditText email=Ui.field(b,"Cloud account email","",false,320),
            password=Ui.field(b,"Cloud account password","",true,1024);
        email.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS);
        EditText master=existing?null:Ui.field(b,"Vault master passphrase","",true,1024);
        TextView number=Ui.text(this,"••• •••",26,Ui.INK,true);
        number.setGravity(Gravity.CENTER);b.addView(number);
        TextView status=Ui.text(this,"Ready. This pairing expires after two minutes.",13,Ui.MUTED,false);
        b.addView(status);
        int stamp=epoch;CloudSettingsStore store=new CloudSettingsStore(this);
        CloudClient client=new CloudClient(()->{if(!active||stamp!=epoch)throw new IOException("Pairing was interrupted.");},getPackageVersion());
        AlertDialog d=dialog("Connect to another device",b);
        final Runnable[] poll={null};
        final CloudAuth.Session[] authSession={null};
        final boolean[] finished={false};
        d.setOnDismissListener(x->{
            dialogs.remove(d);if(!finished[0])client.close();if(peer[0]!=null)peer[0].close();
            clearCloudFields(b);cloudOpen=false;nextCloudCheck=0;
        });
        b.addView(Ui.button(this,peer[0]!=null?"Sign in & request approval":"Sign in & find waiting device",true,()->{
            String address=email.getText().toString().trim(),secret=password.getText().toString();
            String passphrase=master==null?"":master.getText().toString();
            if(!existing&&passphrase.isEmpty()){status.setText("Enter your vault master passphrase to decrypt the synced vault on this phone.");return;}
            password.setText("");if(master!=null)master.setText("");
            cloudTask(status,()->authSession[0]=client.signIn(address,secret),()->{
                if(!d.isShowing())return;
                cloudAssure(client,authSession[0],null,store,status,false,verified->{
                    authSession[0]=verified;
                    cloudTask(status,()->{
                        if(peer[0]==null){
                            List<JSONObject> waiting=client.pairingListWaiting(verified);
                            if(waiting.isEmpty())throw new Exception("No waiting device found. Open Sync & Devices → Add new device on your other PC or phone, then try again.");
                            if(waiting.size()>1)throw new Exception("More than one Add new device window is open. Close the extra one or tap Scan temporary QR below.");
                            JSONObject row=waiting.get(0);
                            peer[0]=DevicePairing.forJoin(row.getString("session_id"),Instant.parse(row.getString("expires_at")).getEpochSecond(),row.getString("initiator_public_key"));
                        }
                        client.pairingRequest(peer[0],verified);
                    },()->{
                        if(!d.isShowing()||peer[0]==null)return;
                        try{
                            String sas=peer[0].securityCode();
                            number.setText(sas.substring(0,3)+" "+sas.substring(3));
                            status.setText("Compare these six digits with your other PC or phone and approve there.");
                            poll[0]=new Runnable(){public void run(){
                                if(!d.isShowing()||finished[0]||peer[0]==null)return;
                                if(System.currentTimeMillis()/1000>=peer[0].expiresUnix){status.setText("Pairing expired. Open Add new device again.");return;}
                                if(busy){handler.postDelayed(this,1500);return;}
                                String[] sealed={null};
                                cloudTask(status,()->sealed[0]=client.pairingSealed(peer[0],verified),()->{
                                    if(!d.isShowing())return;
                                    if(sealed[0]==null){
                                        status.setText("Waiting for your other device to approve the matching six-digit code…");
                                        handler.postDelayed(poll[0],2000);return;
                                    }
                                    JSONObject[] pairedHolder={null};boolean[] needsUnify={false};String[] doneToast={"Connected! All your devices stay synced automatically."};
                                    cloudTask(status,()->{
                                        String secretPairing=peer[0].open(sealed[0]);
                                        JSONObject paired=CloudSnapshot.pairing(secretPairing,null,verified.owner);
                                        if(existing){
                                            if(!engine.isOpen())throw new IOException("Unlock your vault before pairing.");
                                            String currentVaultId=engine.snapshot().getString("vaultId");
                                            if(!paired.getString("vaultId").equals(currentVaultId)){
                                                pairedHolder[0]=paired;needsUnify[0]=true;return;
                                            }
                                            JSONObject old=store.load(currentVaultId);
                                            String oldSlot=old==null?"":old.optString("vaultSlot","");
                                            String oldDevice=old==null?"":old.optString("deviceSlot","");
                                            boolean keepAuto=old==null||old.optBoolean("autoSync",true);
                                            boolean keepInv=old!=null&&old.optBoolean("deviceInventoryConsent",false);
                                            boolean keepAna=old!=null&&old.optBoolean("analyticsConsent",false);
                                            if(old!=null&&oldSlot.equals(paired.getString("vaultSlot"))){
                                                try{
                                                    client.pairingComplete(peer[0],verified);
                                                    client.sync(engine,old,store,verified);
                                                    doneToast[0]="Already on the same cloud vault — synced successfully!";
                                                }finally{CloudSettingsStore.clear(old);CloudSettingsStore.clear(paired);}
                                                return;
                                            }
                                            CloudSettingsStore.clear(old);
                                            JSONObject profile=new JSONObject()
                                                .put("version",1).put("ownerId",verified.owner).put("vaultId",paired.getString("vaultId"))
                                                .put("vaultSlot",paired.getString("vaultSlot")).put("deviceSlot",UUID.randomUUID().toString())
                                                .put("recoveryKey",paired.getString("recoveryKey")).put("refreshToken",verified.refresh)
                                                .put("email",address).put("lastSyncUtc","").put("autoSync",keepAuto)
                                                .put("deviceInventoryConsent",keepInv).put("analyticsConsent",keepAna);
                                            try{
                                                store.writePending(null);store.save(profile);
                                                if(!oldSlot.isEmpty()&&!oldDevice.isEmpty()&&!oldSlot.equals(paired.getString("vaultSlot"))){
                                                    try{client.deleteSnapshot(oldSlot,oldDevice,verified);}catch(Exception ignored){}
                                                }
                                                client.pairingComplete(peer[0],verified);
                                                client.sync(engine,profile,store,verified);
                                            }finally{CloudSettingsStore.clear(profile);CloudSettingsStore.clear(paired);}
                                            return;
                                        }
                                        if(Store.vault(MainActivity.this).exists())throw new IOException("Vault was created during pairing. No data was replaced.");
                                        List<byte[]> snapshots=null;
                                        try{
                                            snapshots=client.firstSnapshots(paired,verified);
                                            VaultEngine.importNew(Store.vault(MainActivity.this),snapshots.get(0),passphrase,Store.device(MainActivity.this));
                                            engine.open(passphrase);engine.revokeTrust();
                                            if(snapshots.size()>1)engine.mergeCloud(snapshots.subList(1,snapshots.size()));
                                            JSONObject profile=new JSONObject()
                                                .put("version",1).put("ownerId",verified.owner).put("vaultId",paired.getString("vaultId"))
                                                .put("vaultSlot",paired.getString("vaultSlot")).put("deviceSlot",UUID.randomUUID().toString())
                                                .put("recoveryKey",paired.getString("recoveryKey")).put("refreshToken",verified.refresh)
                                                .put("email",address).put("lastSyncUtc","").put("autoSync",true);
                                            try{store.writePending(null);store.save(profile);client.pairingComplete(peer[0],verified);client.sync(engine,profile,store,verified);}
                                            finally{CloudSettingsStore.clear(profile);}
                                        }finally{CloudSettingsStore.clear(paired);if(snapshots!=null)for(byte[] s:snapshots)Arrays.fill(s,(byte)0);}
                                    },()->{
                                        if(!needsUnify[0]){finished[0]=true;status.setText(doneToast[0]);d.dismiss();toast(doneToast[0]);showVault();return;}
                                        JSONObject paired=pairedHolder[0];
                                        LinearLayout ub=Ui.column(MainActivity.this);
                                        ub.addView(Ui.text(MainActivity.this,"Your other device uses a different vault on this cloud account.\n\nUnify this phone with that vault so all devices share the exact same passwords? Your current local vault will be backed up first and any unique logins on this phone will be merged automatically.",13,Ui.MUTED,false));
                                        EditText targetMaster=Ui.field(ub,"Master passphrase of your other device's vault","",true,1024);
                                        TextView unifyStatus=Ui.text(MainActivity.this,"Ready to unify.",12,Ui.MUTED,false);
                                        ub.addView(unifyStatus);
                                        AlertDialog ud=dialog("Unify cloud vaults",ub);
                                        boolean[] unified={false};
                                        ud.setOnDismissListener(ux->{dialogs.remove(ud);clearCloudFields(ub);if(!unified[0]){CloudSettingsStore.clear(paired);status.setText("Unification cancelled. Your local vault is unchanged.");}});
                                        ub.addView(Ui.button(MainActivity.this,"Unify & merge",true,()->{
                                            String targetPass=targetMaster.getText().toString();
                                            if(targetPass.isEmpty()){unifyStatus.setText("Enter the master passphrase of your other device's vault.");return;}
                                            targetMaster.setText("");
                                            int[] importedCount={0};
                                            cloudTask(unifyStatus,()->{
                                                if(!engine.isOpen())throw new IOException("Unlock your vault before unifying.");
                                                JSONObject old=store.load(engine.snapshot().getString("vaultId"));
                                                String oldSlot=old==null?"":old.optString("vaultSlot","");
                                                String oldDevice=old==null?"":old.optString("deviceSlot","");
                                                boolean keepAuto=old==null||old.optBoolean("autoSync",true);
                                                boolean keepInv=old!=null&&old.optBoolean("deviceInventoryConsent",false);
                                                boolean keepAna=old!=null&&old.optBoolean("analyticsConsent",false);
                                                CloudSettingsStore.clear(old);
                                                List<byte[]> snapshots=client.firstSnapshots(paired,verified);
                                                try{
                                                    importedCount[0]=VaultEngine.switchToUnifiedCloudVault(Store.vault(MainActivity.this),engine,snapshots,targetPass,Store.device(MainActivity.this));
                                                    engine.open(targetPass);Biometrics.disable(MainActivity.this);
                                                    JSONObject nextProfile=new JSONObject()
                                                        .put("version",1).put("ownerId",verified.owner).put("vaultId",paired.getString("vaultId"))
                                                        .put("vaultSlot",paired.getString("vaultSlot")).put("deviceSlot",UUID.randomUUID().toString())
                                                        .put("recoveryKey",paired.getString("recoveryKey")).put("refreshToken",verified.refresh)
                                                        .put("email",address).put("lastSyncUtc","").put("autoSync",keepAuto)
                                                        .put("deviceInventoryConsent",keepInv).put("analyticsConsent",keepAna);
                                                    try{
                                                        store.writePending(null);store.save(nextProfile);
                                                        if(!oldSlot.isEmpty()&&!oldDevice.isEmpty()&&!oldSlot.equals(paired.getString("vaultSlot"))){
                                                            try{client.deleteSnapshot(oldSlot,oldDevice,verified);}catch(Exception ignored){}
                                                        }
                                                        try{client.pairingComplete(peer[0],verified);}catch(Exception ignored){}
                                                        client.sync(engine,nextProfile,store,verified);
                                                    }finally{CloudSettingsStore.clear(nextProfile);}
                                                }finally{for(byte[] s:snapshots)Arrays.fill(s,(byte)0);}
                                            },()->{
                                                unified[0]=true;CloudSettingsStore.clear(paired);
                                                ud.dismiss();finished[0]=true;d.dismiss();
                                                String msg="Unified and synced!"+(importedCount[0]>0?" "+importedCount[0]+" unique login(s) merged.":"")+" Old vault backed up locally.";
                                                toast(msg);showVault();
                                            });
                                        }));
                                        ub.addView(Ui.button(MainActivity.this,"Cancel",false,ud::dismiss));
                                    });
                                });
                            }};
                            handler.postDelayed(poll[0],300);
                        }catch(Exception error){status.setText("Secure pairing failed: "+error.getMessage());}
                    });
                });
            });
        }));
        if(peer[0]==null){
            b.addView(Ui.button(this,"Scan temporary QR instead",false,()->{d.dismiss();startActivityForResult(new Intent(this,ScanQrActivity.class).putExtra("securePairing",true),15);}));
        }
        b.addView(Ui.button(this,"Cancel pairing",false,d::dismiss));
    }
    private void joinCloud(String scanned){
        if(Store.vault(this).exists()){toast("A vault already exists. Unlock and use Sync to connect it.");return;}
        int stamp=epoch;CloudSettingsStore store=new CloudSettingsStore(this);CloudClient client=new CloudClient(()->{if(!active||stamp!=epoch)throw new IOException("Cloud operation cancelled.");},getPackageVersion());
        LinearLayout b=Ui.column(this);b.addView(Ui.text(this,"Sign in with the same cloud account. Scan or paste the legacy recovery code if your other devices are offline, then unlock with your master passphrase.",13,Ui.MUTED,false));
        b.addView(Ui.button(this,"Scan cloud connection QR",false,()->startActivityForResult(new Intent(this,ScanQrActivity.class).putExtra("cloud",true),14)));
        EditText code=Ui.field(b,"Cloud connection code (BVCLOUD1:…)",scanned,false,1024);code.setSingleLine(false);code.setMaxLines(4);
        EditText email=Ui.field(b,"Cloud account email","",false,320),account=Ui.field(b,"Cloud account password","",true,1024),master=Ui.field(b,"Vault master passphrase","",true,1024);
        TextView status=Ui.text(this,"The first device must finish its initial sync before this step.",13,Ui.MUTED,false);b.addView(status);AlertDialog d=dialog("Restore encrypted cloud vault",b);
        d.setOnDismissListener(x->{dialogs.remove(d);client.close();clearCloudFields(b);});
        b.addView(Ui.button(this,"Sign in & restore",true,()->{
            String pairingCode=code.getText().toString().trim(),address=email.getText().toString().trim(),secret=account.getText().toString(),passphrase=master.getText().toString();account.setText("");master.setText("");
            CloudAuth.Session[] signed={null};cloudTask(status,()->signed[0]=client.signIn(address,secret),()->cloudAssure(client,signed[0],null,store,status,false,verified->cloudTask(status,()->{
                if(Store.vault(this).exists())throw new IOException("A local vault already exists.");JSONObject pairing=CloudSnapshot.pairing(pairingCode,null,verified.owner);
                List<byte[]> snapshots=client.firstSnapshots(pairing,verified);
                try{
                    VaultEngine.importNew(Store.vault(this),snapshots.get(0),passphrase,Store.device(this));
                    engine.open(passphrase);engine.revokeTrust();
                    if(snapshots.size()>1)engine.mergeCloud(snapshots.subList(1,snapshots.size()));
                    JSONObject profile=new JSONObject().put("version",1).put("ownerId",verified.owner).put("vaultId",pairing.getString("vaultId")).put("vaultSlot",pairing.getString("vaultSlot")).put("deviceSlot",UUID.randomUUID().toString()).put("recoveryKey",pairing.getString("recoveryKey")).put("refreshToken",verified.refresh).put("email",address).put("lastSyncUtc","").put("autoSync",true);
                    try{store.save(profile);}finally{CloudSettingsStore.clear(profile);}
                }finally{for(byte[] s:snapshots)Arrays.fill(s,(byte)0);}
            },()->{d.dismiss();showVault();})));
        }));
    }
    private void chooseImport(){startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE),12);}
    @Override protected void onActivityResult(int request,int result,Intent intent){super.onActivityResult(request,result,intent);if(request==13){scannedPairing="";if(result==RESULT_OK&&intent!=null){String code=intent.getStringExtra(ScanQrActivity.RESULT_PAIRING);try{new LocalTransfer(code);scannedPairing=code;}catch(Exception e){toast("The scanned code is not a valid Lockvyn pairing code.");}}return;}if(request==14){if(result==RESULT_OK&&intent!=null)scannedCloud=intent.getStringExtra(ScanQrActivity.RESULT_PAIRING);return;}if(request==15){if(result==RESULT_OK&&intent!=null)scannedSecure=intent.getStringExtra(ScanQrActivity.RESULT_PAIRING);return;}if(result!=RESULT_OK||intent==null||intent.getData()==null){exportBytes=null;return;}Uri uri=intent.getData();
        if(request==11&&exportBytes!=null){byte[] bytes=exportBytes;exportBytes=null;task(()->{try(OutputStream out=getContentResolver().openOutputStream(uri,"wt")){if(out==null)throw new Exception("Cannot write the backup.");out.write(bytes);}},()->toast("Encrypted backup saved."));}
        else if(request==12){task(()->{try(InputStream in=getContentResolver().openInputStream(uri)){if(in==null)throw new Exception("Cannot read this file.");pendingImport=VaultEngine.bounded(in);}},()->importPrompt(pendingImport));}
    }
    private void importPrompt(byte[] bytes){
        if(bytes==null)return;pendingImport=null;
        boolean exists=Store.vault(this).exists(),open=engine.isOpen();
        if(open){try{if(!engine.needsPassphrase(bytes)){task(()->engine.merge(bytes),()->{toast("Backup merged. Concurrent edits are kept as conflict copies.");showVault();});return;}}catch(Exception e){Ui.error(this,e);return;}}
        LinearLayout b=Ui.column(this);EditText password=Ui.field(b,exists?"Current vault passphrase":"Backup master passphrase","",true,1024);EditText incoming=exists?Ui.field(b,"Incoming backup passphrase (if key was rotated)","",true,1024):null;b.addView(Ui.text(this,exists?"Unlock the current vault to merge. A newer key is adopted after verifying its passphrase; local edits are retained.":"Import this encrypted vault to start using it on this phone.",13,Ui.MUTED,false));AlertDialog d=dialog("Import encrypted vault",b);
        b.addView(Ui.button(this,"Import / merge",true,()->{String p=password.getText().toString(),r=incoming==null?"":incoming.getText().toString();password.setText("");if(incoming!=null)incoming.setText("");task(()->{if(exists){if(!engine.isOpen())engine.open(p);if(engine.needsPassphrase(bytes)){engine.mergeUsingPassword(bytes,r.isEmpty()?p:r);Biometrics.disable(this);}else engine.merge(bytes);}else{VaultEngine.importNew(Store.vault(this),bytes,p,Store.device(this));engine.open(p);engine.revokeTrust();}},()->{d.dismiss();showVault();});}));
    }
    private void showPairing(boolean existing){
        showPairing(existing,"");
    }
    private void showPairing(boolean existing,String scanned){
        LinearLayout b=Ui.column(this);b.addView(Ui.text(this,"Start a private transfer in Windows and keep its window open. Connect both devices to the same local Wi-Fi or hotspot, then scan its current QR. Internet is not required.",13,Ui.MUTED,false));
        b.addView(Ui.button(this,"Scan QR code",true,()->{if(!busy)startActivityForResult(new Intent(this,ScanQrActivity.class),13);}));Ui.gap(b,18);
        EditText code=Ui.field(b,"Pairing code (BV1:…)",scanned,false,4096);code.setSingleLine(false);code.setMaxLines(4);code.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);code.setSelectAllOnFocus(true);
        if(!scanned.isEmpty())b.addView(Ui.text(this,"QR scanned. Tap Connect & transfer to continue.",13,Ui.PURPLE,true));
        TextView status=Ui.text(this,"Ready to connect over local Wi-Fi.",13,Ui.MUTED,false);b.addView(status);
        boolean[] continueTransfer={false};java.util.concurrent.atomic.AtomicBoolean abandoned=new java.util.concurrent.atomic.AtomicBoolean();AlertDialog d=dialog("Connect your devices",b);
        d.setOnDismissListener(x->{clearCloudFields(b);dialogs.remove(d);if(!continueTransfer[0]){abandoned.set(true);cancelLocalTransfer();pendingImport=null;}});
        b.addView(Ui.button(this,"Connect & transfer",true,()->{
            if(busy)return;String c=code.getText().toString().trim();int stamp=epoch;
            task(()->{
                LocalTransfer connection=new LocalTransfer(c,(socket,host)->LocalWifi.bind(this,socket,host),message->handler.post(()->{if(active&&epoch==stamp&&d.isShowing()){status.setText(message);lastTouch=SystemClock.elapsedRealtime();}}));
                pendingTransfer=connection;
                try{
                    if(!active||epoch!=stamp||abandoned.get()){connection.cancel();throw new IOException("Transfer cancelled.");}
                    byte[] bytes=connection.download();if(!active||epoch!=stamp){connection.cancel();throw new IOException("Transfer cancelled.");}
                    pendingImport=bytes;
                    if(engine.isOpen()&&!engine.needsPassphrase(bytes)){engine.merge(bytes);connection.upload(engine.export());pendingImport=null;pendingTransfer=null;}
                }catch(Exception failure){connection.cancel();if(pendingTransfer==connection)pendingTransfer=null;pendingImport=null;throw failure;}
            },()->{continueTransfer[0]=true;d.dismiss();if(pendingImport==null){toast("Both devices have the merged vault.");showVault();}else pairingImportPrompt(pendingImport);});
        }));
        b.addView(Ui.button(this,"Cancel transfer",false,d::dismiss));
    }
    private void pairingImportPrompt(byte[] bytes){
        pendingImport=null;LocalTransfer connection=pendingTransfer;if(connection==null)return;boolean exists=Store.vault(this).exists();LinearLayout b=Ui.column(this);EditText master=Ui.field(b,exists?"Current phone passphrase":"Windows vault passphrase","",true,1024);EditText incoming=exists?Ui.field(b,"Incoming passphrase if rotated","",true,1024):null;b.addView(Ui.text(this,"Unlock the received vault locally. Keep the Windows transfer window open. No passphrase is sent over the network. If sending fails, your phone keeps its merged data.",13,Ui.MUTED,false));AlertDialog d=dialog("Complete the encrypted transfer",b);
        boolean[] finished={false};d.setOnDismissListener(x->{clearCloudFields(b);dialogs.remove(d);if(!finished[0])cancelLocalTransfer();});
        b.addView(Ui.button(this,"Unlock & complete transfer",true,()->{String p=master.getText().toString(),r=incoming==null?"":incoming.getText().toString();master.setText("");if(incoming!=null)incoming.setText("");int stamp=epoch;task(()->{if(!active||epoch!=stamp||pendingTransfer!=connection)throw new IOException("Transfer cancelled.");if(exists){if(!engine.isOpen())engine.open(p);if(engine.needsPassphrase(bytes)){engine.mergeUsingPassword(bytes,r.isEmpty()?p:r);Biometrics.disable(this);}else engine.merge(bytes);}else{VaultEngine.importNew(Store.vault(this),bytes,p,Store.device(this));engine.open(p);engine.revokeTrust();}connection.upload(engine.export());pendingTransfer=null;},()->{finished[0]=true;d.dismiss();toast("Transfer complete.");showVault();});}));
        b.addView(Ui.button(this,"Cancel transfer",false,d::dismiss));
    }
    private android.content.SharedPreferences announcementPreferences(){
        return getSharedPreferences("lockvyn-announcements",MODE_PRIVATE);
    }
    private boolean announcementAlertsEnabled(){
        return announcementPreferences().getBoolean("alerts_enabled",false);
    }
    private void registerAnnouncementConnectivity(){
        if(Build.VERSION.SDK_INT<21||announcementNetworkCallback!=null)return;
        announcementConnectivity=(ConnectivityManager)getSystemService(CONNECTIVITY_SERVICE);
        if(announcementConnectivity==null)return;
        announcementNetworkCallback=new ConnectivityManager.NetworkCallback(){
            @Override public void onAvailable(Network network){
                if(announcementAlertsEnabled())requestAnnouncements(false);
            }
        };
        try{
            NetworkRequest request=new NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build();
            announcementConnectivity.registerNetworkCallback(request,announcementNetworkCallback);
        }catch(Exception e){announcementNetworkCallback=null;announcementConnectivity=null;}
    }
    private void unregisterAnnouncementConnectivity(){
        if(announcementConnectivity!=null&&announcementNetworkCallback!=null){
            try{announcementConnectivity.unregisterNetworkCallback(announcementNetworkCallback);}
            catch(Exception ignored){}
        }
        announcementNetworkCallback=null;announcementConnectivity=null;
    }
    private int announcementVersionCode(){
        try{
            android.content.pm.PackageInfo info=getPackageManager().getPackageInfo(getPackageName(),0);
            return Build.VERSION.SDK_INT>=28?(int)info.getLongVersionCode():info.versionCode;
        }catch(Exception e){return 1;}
    }
    private void requestAnnouncements(boolean manual){
        if(!manual&&!announcementAlertsEnabled())return;
        synchronized(announcementLock){if(announcementFetchBusy)return;announcementFetchBusy=true;}
        int version=announcementVersionCode();
        String locale=Locale.getDefault().getLanguage().equalsIgnoreCase("ar")?"ar":"en";
        cloudWorker.execute(()->{
            List<AnnouncementClient.Notice> notices=null;Exception failure=null;
            try{notices=AnnouncementClient.fetch(version,locale);}catch(Exception e){failure=e;}
            List<AnnouncementClient.Notice> fetched=notices;Exception error=failure;
            runOnUiThread(()->{
                synchronized(announcementLock){announcementFetchBusy=false;}
                if(!active||isFinishing())return;
                if(error!=null){if(manual)toast("Could not load announcements. Connect to the internet and try again.");return;}
                if(manual){showAnnouncementList(fetched);return;}
                if(announcementAlertsEnabled())showAnnouncementAlerts(fetched);
            });
        });
    }
    private void showAnnouncementList(List<AnnouncementClient.Notice> notices){
        StringBuilder text=new StringBuilder();
        for(AnnouncementClient.Notice notice:notices){
            if(text.length()>0)text.append("\n\n");
            text.append(notice.title).append(" · ").append(notice.severity).append("\n").append(notice.body);
        }
        if(text.length()==0)text.append("There are no active notices for this platform version.");
        AlertDialog d=new AlertDialog.Builder(this).setTitle("Announcements & notices")
            .setMessage(text.toString()).setPositiveButton("Close",null).create();
        dialogs.add(d);d.setOnDismissListener(x->dialogs.remove(d));d.show();
    }
    private void showAnnouncementAlerts(List<AnnouncementClient.Notice> notices){
        android.content.SharedPreferences prefs=announcementPreferences();
        Set<String> seen=new HashSet<>(prefs.getStringSet("seen_notice_ids",Collections.emptySet()));
        List<AnnouncementClient.Notice> unseen=new ArrayList<>();
        for(AnnouncementClient.Notice notice:notices)
            if(notice.notify&&seen.add(notice.id))unseen.add(notice);
        if(unseen.isEmpty())return;
        while(seen.size()>200){Iterator<String> it=seen.iterator();if(it.hasNext()){it.next();it.remove();}else break;}
        prefs.edit().putStringSet("seen_notice_ids",seen).apply();
        StringBuilder text=new StringBuilder();
        for(AnnouncementClient.Notice notice:unseen.subList(0,Math.min(3,unseen.size()))){
            if(text.length()>0)text.append("\n\n");
            text.append(notice.title).append(" · ").append(notice.severity).append("\n").append(notice.body);
        }
        AlertDialog d=new AlertDialog.Builder(this).setTitle("Lockvyn notice")
            .setMessage(text.toString()).setPositiveButton("Read all notices",(dialog,which)->requestAnnouncements(true))
            .setNegativeButton("Close",null).create();
        dialogs.add(d);d.setOnDismissListener(x->dialogs.remove(d));d.show();
    }
    private interface SupportTicketReady {void accept(JSONObject response);}
    private void supportTicketRequest(CloudClient client,JSONObject profile,CloudSettingsStore store,
            TextView status,JSONObject payload,SupportTicketReady ready){
        cloudRefresh(client,profile,store,status,signed->{
            byte[][] bytes={null};
            cloudTask(status,()->bytes[0]=client.supportTickets(payload,signed.access),()->{
                try{ready.accept(StrictJson.object(new String(bytes[0],StandardCharsets.UTF_8)));}
                catch(Exception error){status.setText("Support response was invalid. Your offline vault remains available.");}
                finally{if(bytes[0]!=null)Arrays.fill(bytes[0],(byte)0);}
            });
        });
    }
    private void supportTicketThread(CloudClient client,JSONObject profile,CloudSettingsStore store,
            String ticketId,TextView thread,TextView status){
        try{
            supportTicketRequest(client,profile,store,status,new JSONObject().put("action","ticketGet").put("ticketId",ticketId),response->{
                JSONArray messages=response.optJSONArray("messages");StringBuilder text=new StringBuilder();
                if(messages!=null)for(int i=0;i<messages.length();i++){
                    JSONObject item=messages.optJSONObject(i);if(item==null)continue;
                    text.append(item.optString("senderRole","user").equals("agent")?"Support: ":"You: ")
                        .append(item.optString("body","")).append("\n\n");
                }
                thread.setText(text.length()==0?"No messages yet.":text.toString());
                JSONObject ticket=response.optJSONObject("ticket");
                status.setText(ticket==null?"Loaded ticket.":"Ticket "+ticketId+" · "+ticket.optString("status","open"));
            });
        }catch(Exception error){status.setText("Could not load this support request.");}
    }
    private void supportTicketList(CloudClient client,JSONObject profile,CloudSettingsStore store,
            LinearLayout list,TextView thread,TextView status,String[] selectedId,String preferredId){
        try{
            supportTicketRequest(client,profile,store,status,new JSONObject().put("action","ticketList"),response->{
                list.removeAllViews();JSONArray tickets=response.optJSONArray("tickets");
                String selected=null;
                if(tickets!=null)for(int i=0;i<tickets.length();i++){
                    JSONObject item=tickets.optJSONObject(i);if(item==null)continue;
                    String id=item.optString("id","");if(!VaultEngine.id(id))continue;
                    String label=item.optString("subject","Support request")+" · "+item.optString("status","open");
                    if(item.optString("priority","normal").equals("high"))label+=" · high";
                    final String ticketId=id;
                    list.addView(Ui.button(this,label,false,()->{
                        selectedId[0]=ticketId;
                        supportTicketThread(client,profile,store,ticketId,thread,status);
                    }));
                    if(selected==null)selected=id;
                    if(id.equals(preferredId))selected=id;
                }
                selectedId[0]=selected;
                if(selected==null){
                    thread.setText("No requests yet. Create a support request above.");
                    status.setText("No support requests yet.");
                }else supportTicketThread(client,profile,store,selected,thread,status);
            });
        }catch(Exception error){status.setText("Could not load support requests.");}
    }
    private void supportTickets(CloudClient client,JSONObject profile,CloudSettingsStore store,TextView cloudStatus){
        LinearLayout b=Ui.column(this);
        b.addView(Ui.text(this,"Create a private in-app request and track replies here. Cloud sign-in is required; the vault remains available offline.",13,Ui.MUTED,false));
        EditText subject=Ui.field(b,"Short title","",false,120);
        EditText description=Ui.field(b,"Describe what you need help with","",false,4000);
        description.setMinLines(4);description.setGravity(Gravity.TOP|Gravity.START);
        CheckBox consent=check(b,"Include optional sanitized diagnostics (platform, app version, Android version and error code). No vault data, email, device ID, credentials or raw logs.",false);
        TextView preview=Ui.text(this,"Diagnostics are off until enabled.",12,Ui.MUTED,false);b.addView(preview);
        consent.setOnCheckedChangeListener((button,enabled)->preview.setText(enabled
            ?"Preview: Android · app "+getPackageVersion()+" · OS "+(Build.VERSION.RELEASE==null?"unknown":Build.VERSION.RELEASE)+" · error code MANUAL"
            :"Diagnostics are off until enabled."));
        b.addView(Ui.text(this,"Your support requests",14,Ui.INK,true));
        LinearLayout list=Ui.column(this);b.addView(list);
        TextView thread=Ui.text(this,"Choose a request to read its replies.",13,Ui.INK,false);b.addView(thread);
        EditText reply=Ui.field(b,"Reply to selected request","",false,4000);reply.setMinLines(3);reply.setGravity(Gravity.TOP|Gravity.START);
        TextView status=Ui.text(this,"Ready.",12,Ui.MUTED,false);b.addView(status);
        final String[] selectedId={null};
        b.addView(Ui.button(this,"Refresh requests",false,()->supportTicketList(client,profile,store,list,thread,status,selectedId,selectedId[0])));
        b.addView(Ui.button(this,"Create request",true,()->{
            String title=subject.getText().toString().trim(),body=description.getText().toString().trim();
            if(title.length()<3||body.isEmpty()){status.setText("Enter a title and describe the issue.");return;}
            try{
                JSONObject ticket=new JSONObject().put("subject",title).put("body",body).put("diagnosticConsent",consent.isChecked());
                if(consent.isChecked()){
                    String version=getPackageVersion();
                    ticket.put("diagnostics",new JSONObject().put("platform","android").put("appVersion",version)
                        .put("osVersion",Build.VERSION.RELEASE==null?"unknown":Build.VERSION.RELEASE).put("errorCode","MANUAL"));
                }else ticket.put("diagnostics",JSONObject.NULL);
                supportTicketRequest(client,profile,store,status,new JSONObject().put("action","ticketCreate").put("ticket",ticket),response->{
                    JSONObject created=response.optJSONObject("ticket");String id=created==null?"":created.optString("id","");
                    subject.setText("");description.setText("");consent.setChecked(false);
                    supportTicketList(client,profile,store,list,thread,status,selectedId,id);
                });
            }catch(Exception error){status.setText("Could not prepare the support request.");}
        }));
        b.addView(Ui.button(this,"Send reply",false,()->{
            String id=selectedId[0],body=reply.getText().toString().trim();
            if(id==null||body.isEmpty()){status.setText("Choose a request and enter a reply.");return;}
            try{supportTicketRequest(client,profile,store,status,new JSONObject().put("action","ticketReply").put("ticketId",id).put("body",body),response->{
                reply.setText("");supportTicketList(client,profile,store,list,thread,status,selectedId,id);
            });}
            catch(Exception error){status.setText("Could not prepare the reply.");}
        }));
        b.addView(Ui.button(this,"Close selected request",false,()->{
            String id=selectedId[0];if(id==null){status.setText("Choose a request first.");return;}
            try{supportTicketRequest(client,profile,store,status,new JSONObject().put("action","ticketClose").put("ticketId",id),response->supportTicketList(client,profile,store,list,thread,status,selectedId,id));}
            catch(Exception error){status.setText("Could not close the request.");}
        }));
        b.addView(Ui.button(this,"Reopen selected request",false,()->{
            String id=selectedId[0];if(id==null){status.setText("Choose a request first.");return;}
            try{supportTicketRequest(client,profile,store,status,new JSONObject().put("action","ticketReopen").put("ticketId",id),response->supportTicketList(client,profile,store,list,thread,status,selectedId,id));}
            catch(Exception error){status.setText("Could not reopen the request.");}
        }));
        AlertDialog ticketDialog=dialog("Support tickets",b);
        ticketDialog.setOnDismissListener(x->{dialogs.remove(ticketDialog);clearCloudFields(b);});
        supportTicketList(client,profile,store,list,thread,status,selectedId,null);
    }
    private String getPackageVersion(){
        try{return getPackageManager().getPackageInfo(getPackageName(),0).versionName;}
        catch(Exception ignored){return "unknown";}
    }
    private void refreshAutofillSettingsState(){
        if(autofillSettingsStatus!=null)
            autofillSettingsStatus.setText(AutofillStatus.summary(this));
        if(autofillSettingsButton!=null)
            autofillSettingsButton.setText(AutofillStatus.isEnabled(this)?"Disable Android Autofill":"Enable Android Autofill");
    }
    private void settings(){
        if(!engine.isOpen()||busy)return;
        LinearLayout b=Ui.column(this);
        b.addView(Ui.text(this,"Security, Autofill and software updates.",14,Ui.MUTED,false));
        Ui.gap(b,12);
        LinearLayout provider=Ui.card(this,Ui.SOFT);
        provider.addView(Ui.text(this,"Android Autofill",18,Ui.INK,true));
        TextView providerStatus=Ui.text(this,AutofillStatus.summary(this),13,Ui.MUTED,false);
        provider.addView(providerStatus);b.addView(provider);
        autofillSettingsStatus=providerStatus;
        autofillSettingsButton=Ui.button(this,AutofillStatus.isEnabled(this)?"Disable Android Autofill":"Enable Android Autofill",true,()->{
            if(AutofillStatus.isEnabled(this)){
                // Only the currently selected Autofill service can disable itself.
                // This does not delete the vault or change another provider.
                try{
                    AutofillManager manager=getSystemService(AutofillManager.class);
                    if(manager==null)throw new IllegalStateException("Android Autofill is unavailable.");
                    manager.disableAutofillServices();
                    refreshAutofillSettingsState();
                    if(AutofillStatus.isEnabled(this))
                        toast("Android still reports Lockvyn selected. Check system Autofill settings.");
                    else toast("Lockvyn Autofill disabled. Saved passwords are unchanged.");
                }catch(Exception e){
                    refreshAutofillSettingsState();
                    toast("Could not disable Autofill here. Select None in Android Autofill settings.");
                    try{startActivity(new Intent(Settings.ACTION_SETTINGS));}catch(Exception ignored){}
                }
                return;
            }
            try{
                startActivity(new Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
                    Uri.parse("package:"+getPackageName())));
            }catch(Exception e){
                toast("Choose Lockvyn as your Autofill provider in Android settings.");
                try{startActivity(new Intent(Settings.ACTION_SETTINGS));}catch(Exception ignored){}
            }
        });
        b.addView(autofillSettingsButton);
        b.addView(Ui.button(this,Biometrics.available(this)?"Disable fingerprint unlock":"Enable fingerprint unlock",false,()->{
            try{
                if(Biometrics.available(this)){Biometrics.disable(this);toast("Fingerprint unlock disabled.");}
                else Biometrics.enable(this,engine.biometricKey(),(key,error)->{
                    if(error!=null)Ui.error(this,error);
                    else toast("Fingerprint unlock enabled for this phone.");
                });
            }catch(Exception e){Ui.error(this,e);}
        }));
        b.addView(Ui.button(this,"Software updates",false,this::appUpdates));
        b.addView(Ui.button(this,"Read announcements & notices",false,()->requestAnnouncements(true)));
        final Button[] announcementToggle=new Button[1];
        announcementToggle[0]=Ui.button(this,"",false,()->{
            boolean enabled=!announcementAlertsEnabled();
            announcementPreferences().edit().putBoolean("alerts_enabled",enabled).apply();
            announcementToggle[0].setText("In-app notice alerts: "+(enabled?"On":"Off"));
            toast(enabled?"In-app notice alerts enabled on this phone.":"In-app notice alerts disabled.");
            if(enabled)requestAnnouncements(false);
        });
        announcementToggle[0].setText("In-app notice alerts: "+(announcementAlertsEnabled()?"On":"Off"));
        b.addView(announcementToggle[0]);

        b.addView(Ui.button(this,"Cloud account security · 2FA",false,()->cloud()));
        LinearLayout advanced=Ui.column(this);advanced.setVisibility(View.GONE);
        advanced.addView(Ui.text(this,"Troubleshooting & security options",16,Ui.INK,true));
        TextView lastRequest=Ui.text(this,AutofillStatus.diagnostic(this),12,Ui.MUTED,false);
        advanced.addView(lastRequest);
        advanced.addView(Ui.button(this,"Refresh Autofill status",false,()->{
            refreshAutofillSettingsState();
            lastRequest.setText(AutofillStatus.diagnostic(this));
        }));
        advanced.addView(Ui.button(this,"Clear Autofill diagnostics",false,()->{
            AutofillStatus.clear(this);lastRequest.setText(AutofillStatus.diagnostic(this));
        }));
        advanced.addView(Ui.button(this,"Revoke all Autofill app approvals",false,
            ()->task(engine::revokeTrust,()->toast("Approvals revoked. Apps must be approved again."))));
        Ui.gap(advanced,16);
        EditText current=Ui.field(advanced,"Current master passphrase","",true,1024);
        EditText next=Ui.field(advanced,"New master passphrase (16+ characters)","",true,1024);
        EditText confirm=Ui.field(advanced,"Confirm new passphrase","",true,1024);
        advanced.addView(Ui.button(this,"Change master passphrase",false,()->{
            String oldPassword=current.getText().toString(),newPassword=next.getText().toString();
            if(!newPassword.equals(confirm.getText().toString())){toast("Passphrases do not match.");return;}
            current.setText("");next.setText("");confirm.setText("");
            task(()->{engine.changePassword(oldPassword,newPassword);Biometrics.disable(this);},
                 ()->toast("Passphrase changed. Older backups still use their original passphrase."));
        }));
        advanced.addView(Ui.text(this,"Your encrypted vault is not uploaded for Autofill. Keep a separate encrypted backup before changing master passphrases.",12,Ui.MUTED,false));
        b.addView(Ui.button(this,"Advanced security & troubleshooting ▾",false,
            ()->advanced.setVisibility(advanced.getVisibility()==View.GONE?View.VISIBLE:View.GONE)));
        b.addView(advanced);
        AlertDialog settingsDialog=dialog("Settings",b);
        settingsDialog.setOnDismissListener(x->{
            dialogs.remove(settingsDialog);
            current.setText("");next.setText("");confirm.setText("");
        });
    }
}
