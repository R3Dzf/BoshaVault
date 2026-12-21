package com.bosha.vault;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.json.JSONObject;

/** Short-lived ECDH device pairing; QR and temporary codes NEVER contain the cloud recovery key. */
final class DevicePairing implements AutoCloseable {
    static final String PREFIX="BVPAIR2:";
    final String sessionId, initiatorKey, publicKey;
    final long expiresUnix;
    private final KeyPair keys;
    private boolean closed;
    private boolean used;

    /** Joiner from scanned/pasted BVPAIR2: invitation. */
    DevicePairing(String invitation)throws Exception {
        if(invitation==null||!invitation.startsWith(PREFIX)||invitation.length()>1024||invitation.length()<100)
            throw new Exception("Scan or paste a current Lockvyn Add device pairing code.");
        byte[] source=decodeUrl(invitation.substring(PREFIX.length()),512);
        JSONObject j;
        try{j=StrictJson.object(new String(source,StandardCharsets.UTF_8));}
        finally{Arrays.fill(source,(byte)0);}
        if(j.getInt("version")!=2)throw new Exception("Unsupported pairing version.");
        sessionId=j.getString("sessionId");expiresUnix=j.getLong("expiresUnix");initiatorKey=j.getString("publicKey");
        validateSession(sessionId,expiresUnix,initiatorKey);
        keys=generateKeyPair();
        publicKey=Base64.getEncoder().encodeToString(keys.getPublic().getEncoded());
        if(publicKey.equals(initiatorKey))throw new Exception("Invalid pairing key.");
    }

    private DevicePairing(String sessionId,long expiresUnix,String initiatorKey,KeyPair keys,String publicKey){
        this.sessionId=sessionId;this.expiresUnix=expiresUnix;this.initiatorKey=initiatorKey;
        this.keys=keys;this.publicKey=publicKey;
    }

    /** Initiator / approver mode: any connected Android phone can approve a new PC or phone. */
    static DevicePairing create()throws Exception{
        KeyPair pair=generateKeyPair();
        String pub=Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        return new DevicePairing(UUID.randomUUID().toString(),System.currentTimeMillis()/1000+120,pub,pair,pub);
    }

    /** Joiner mode from an active waiting relay session without requiring a QR scan. */
    static DevicePairing forJoin(String sessionId,long expiresUnix,String initiatorKey)throws Exception{
        validateSession(sessionId,expiresUnix,initiatorKey);
        KeyPair pair=generateKeyPair();
        String pub=Base64.getEncoder().encodeToString(pair.getPublic().getEncoded());
        if(pub.equals(initiatorKey))throw new Exception("Invalid pairing key.");
        return new DevicePairing(sessionId,expiresUnix,initiatorKey,pair,pub);
    }

    String invitation()throws Exception{
        check();
        JSONObject body=new JSONObject().put("version",2).put("sessionId",sessionId)
            .put("expiresUnix",expiresUnix).put("publicKey",publicKey);
        byte[] raw=body.toString().getBytes(StandardCharsets.UTF_8);
        try{return PREFIX+Base64.getUrlEncoder().withoutPadding().encodeToString(raw);}
        finally{Arrays.fill(raw,(byte)0);}
    }

    String securityCode()throws Exception{return securityCode(initiatorKey);}

    String securityCode(String peerPublicKey)throws Exception{
        byte[] h=derive(peerPublicKey,"SAS");
        try {long bits=ByteBuffer.wrap(h).getInt()&0xffffffffL;return String.format(Locale.ROOT,"%06d",bits%1000000L);}
        finally {Arrays.fill(h,(byte)0);}
    }

    String seal(String pairingCode,String recipientPublicKey)throws Exception{
        check();
        if(used)throw new Exception("This pairing session was already approved.");
        if(!publicKey.equals(initiatorKey))throw new Exception("Only the approving device can seal pairing data.");
        if(pairingCode==null||!pairingCode.startsWith("BVCLOUD1:")||pairingCode.length()<100||pairingCode.length()>1024)
            throw new Exception("Invalid vault pairing payload.");
        byte[] key=derive(recipientPublicKey,"AES"),nonce=new byte[12],plain=pairingCode.getBytes(StandardCharsets.UTF_8),
            sealed=new byte[0],combined=new byte[0];
        try{
            new SecureRandom().nextBytes(nonce);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,nonce));
            cipher.updateAAD(aad(publicKey,recipientPublicKey));
            sealed=cipher.doFinal(plain);
            combined=new byte[nonce.length+sealed.length];
            System.arraycopy(nonce,0,combined,0,nonce.length);
            System.arraycopy(sealed,0,combined,nonce.length,sealed.length);
            used=true;
            return Base64.getEncoder().encodeToString(combined);
        }finally{
            Arrays.fill(key,(byte)0);Arrays.fill(nonce,(byte)0);Arrays.fill(plain,(byte)0);
            Arrays.fill(sealed,(byte)0);Arrays.fill(combined,(byte)0);
        }
    }

    String open(String response)throws Exception{
        check();
        if(used)throw new Exception("This pairing session was already completed.");
        if(response==null||response.length()<70||response.length()>4096)throw new Exception("Invalid encrypted pairing response.");
        byte[] combined=Base64.getDecoder().decode(response),key=derive(initiatorKey,"AES"),plain=new byte[0];
        try{
            if(combined.length<12+16+100||combined.length>2048)throw new Exception("Invalid pairing response size.");
            byte[] nonce=Arrays.copyOf(combined,12);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,nonce));
            cipher.updateAAD(aad(initiatorKey,publicKey));
            plain=cipher.doFinal(combined,12,combined.length-12);
            String code=new String(plain,StandardCharsets.UTF_8);
            if(!code.startsWith("BVCLOUD1:")||code.length()>1024)throw new Exception("Invalid vault pairing payload.");
            used=true;
            return code;
        }catch(GeneralSecurityException invalid){
            throw new Exception("Device pairing authentication failed; restart pairing.",invalid);
        }finally{Arrays.fill(key,(byte)0);Arrays.fill(combined,(byte)0);Arrays.fill(plain,(byte)0);}
    }

    private byte[] derive(String peerPublicKey,String purpose)throws Exception{
        check();
        PublicKey peer=parseKey(peerPublicKey);
        String recipient=publicKey.equals(initiatorKey)?peerPublicKey:publicKey;
        KeyAgreement dh=KeyAgreement.getInstance("ECDH");dh.init(keys.getPrivate());dh.doPhase(peer,true);
        byte[] shared=dh.generateSecret(),salt=MessageDigest.getInstance("SHA-256").digest(aad(initiatorKey,recipient));
        try{
            byte[] prk=hmac(salt,shared);
            try{return hmac(prk,purpose.getBytes(StandardCharsets.US_ASCII));}
            finally{Arrays.fill(prk,(byte)0);}
        }finally{Arrays.fill(shared,(byte)0);Arrays.fill(salt,(byte)0);}
    }

    private byte[] aad(String initiator,String recipient){
        return ("Lockvyn.Pairing.v2|"+sessionId+"|"+initiator+"|"+recipient).getBytes(StandardCharsets.UTF_8);
    }
    private static KeyPair generateKeyPair()throws Exception{
        KeyPairGenerator generator=KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"),new SecureRandom());
        return generator.generateKeyPair();
    }
    private static void validateSession(String sessionId,long expiresUnix,String initiatorKey)throws Exception{
        if(!VaultEngine.id(sessionId)||UUID.fromString(sessionId).equals(new UUID(0,0)))throw new Exception("Invalid pairing session.");
        long now=System.currentTimeMillis()/1000;
        if(expiresUnix<=now||expiresUnix>now+165)throw new Exception("Pairing expired. Start Add new device again.");
        parseKey(initiatorKey);
    }
    private static byte[] hmac(byte[] key,byte[] input)throws Exception{
        Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(key,"HmacSHA256"));return mac.doFinal(input);
    }
    static PublicKey parseKey(String text)throws Exception{
        if(text==null||text.length()<110||text.length()>180)throw new Exception("Invalid pairing public key.");
        byte[] der=Base64.getDecoder().decode(text);
        try{
            PublicKey result=KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der));
            if(!(result instanceof ECPublicKey)||((ECPublicKey)result).getParams().getCurve().getField().getFieldSize()!=256||
               !((ECPublicKey)result).getParams().getOrder().equals(new java.math.BigInteger("115792089210356248762697446949407573529996955224135760342422259061068512044369")))
                throw new Exception("Device pairing requires NIST P-256.");
            return result;
        }finally{Arrays.fill(der,(byte)0);}
    }
    private static byte[] decodeUrl(String text,int max)throws Exception{
        if(text.length()>max*2||!text.matches("[A-Za-z0-9_-]+"))throw new Exception("Invalid pairing code.");
        byte[] bytes=Base64.getUrlDecoder().decode(text);
        if(bytes.length>max){Arrays.fill(bytes,(byte)0);throw new Exception("Pairing code too long.");}
        return bytes;
    }
    private void check()throws Exception{
        if(closed)throw new Exception("Pairing has been closed.");
        if(System.currentTimeMillis()/1000>=expiresUnix)throw new Exception("Pairing expired. Start again.");
    }
    @Override public void close(){closed=true;}
}
