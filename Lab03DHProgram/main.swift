//
//  main.swift
//  Lab03DHProgram
//
//  Created by Jelani Scotchman on 2/15/26.
//

import Foundation
import BigInt
import CryptoKit
//Define Diffie Hellman Constants G and P
//Claude AI used to assist in formatting copy and pasted P and G values


let P = BigUInt("""
    FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1
    29024E088A67CC74020BBEA63B139B22514A08798E3404DD
    EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245
    E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED
    EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D
    C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F
    83655D23DCA3AD961C62F356208552BB9ED529077096966D
    670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B
    E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9
    DE2BCBF6955817183995497CEA956AE515D2261898FA0510
    15728E5A8AACAA68FFFFFFFFFFFFFFFF
    """.replacingOccurrences(of: "\n", with: ""),
    radix: 16
)!

let G = 2




main()




//Claude AI used to change Python Template Main Print Statements into Swift to reduce menial action, many changes still had to be made manually to account for personal namingConventions
func main(){
    print("SCENARIO A: BENIGN (SECURE) COMMUNICATION")
    let alice = Entity(name: "Alice")
    let bob = Entity(name: "Bob")
    let net = Network(existsInterceptor: false)

    print("Step 0: Global Group Parameters")
    print("G (Generator): \(G)")
    print("P (Prime): \(P)")

    //Caluclate Keys
    alice.calculatePrivateKey()
    bob.calculatePrivateKey()
    alice.calculatePublicKey()
    bob.calculatePublicKey()
    print("\n\n\nAlice Private (a): \(alice.privateKey ?? BigUInt(0))")
    let alicePub = alice.getPublicHex()
    print("Alice Public (A = G^a mod P): \(alicePub ?? "0")")
    let keyForBob = net.send(sender: "Alice", recipient: "Bob", payload: alicePub!)

    let bobPub = bob.getPublicHex()
    print("Bob Private (b): \(bob.privateKey ?? BigUInt(0))")
    print("Bob Public (B = G^b mod P): \(bobPub ?? "0")")
    
    let keyForAlice = net.send(sender: "Bob", recipient: "Alice", payload: bobPub!)
    
    print("\nStep 1: Public Key Exchange")
    
    print("Bob received Key: \(keyForBob) ")
    print("Alice received Key: \(keyForAlice) ")

    print("\nStep 2: Establishing Sessions")
    alice.establishSession(partnerKey: keyForAlice)
    bob.establishSession(partnerKey: keyForBob)
    
    print("[Status]: Shared Secret computed: S = B^a mod P = A^b mod P")
    print("Alice Calculated Shared Key \(alice.sessionPRNG?.seedInt ?? 0)")
    print("Bob Calculated Shared Key \(bob.sessionPRNG?.seedInt ?? 0)")
    print("Shared Key Match Status: \(bob.sessionPRNG?.seedInt == alice.sessionPRNG?.seedInt)")

    print("\nStep 3: Secure Message Transmission")
    let message = Data("Use Utkarsh for the test".utf8) //UTF and Data convert string into bytes
    print("Alice is sending \(String(data: message, encoding: .utf8)!)")
    print("PRNG Generator Setup: \(alice.sessionPRNG?.byteState ?? [])")
    let encryptedMsg = streamCipher(plainText: message, prng: alice.sessionPRNG!)
    print("Encrypted Hex: \(encryptedMsg.map { String(format: "%02hhx", $0) }.joined())") //AI used
    print("PRNG Generator Setup: \(bob.sessionPRNG?.byteState ?? [])")
    let deliveredData = net.send(sender: "Alice", recipient: "Bob", payload: encryptedMsg)
    let finalMessage = streamCipher(plainText: deliveredData, prng: bob.sessionPRNG!)
    print("Bob decrypted: \(String(data: finalMessage, encoding: .utf8) ?? "decode error")")
    print("\n\n\n\n\n")
    
    
    
    
    
    
    
    
    
    
    print("SCENARIO B: MALICIOUS (MITM) ATTACK")
    let Alice = Entity(name: "Alice")
    Alice.calculatePrivateKey()
    Alice.calculatePublicKey()
    let Bob = Entity(name: "Bob")
    Bob.calculatePrivateKey()
    Bob.calculatePublicKey()
    let net2 = Network(existsInterceptor: true)
    net2.createInterceptor(interceptorName: "Mallory")

    print("Alice Private (a): \(Alice.privateKey ?? BigUInt(0))")
    let AlicePub = alice.getPublicHex()
    print("Alice Public (A = G^a mod P): \(AlicePub ?? "0")")

    let BobPub = Bob.getPublicHex()
    print("Bob Private (b): \(Bob.privateKey ?? BigUInt(0))")
    print("Bob Public (B = G^b mod P): \(BobPub ?? "0")")
    print("Mallory Private (m): \(net2.interceptor!.privateKey ?? BigUInt(0))")
    print("Mallory Public (M): \(net2.interceptor!.getPublicHex() ?? "0")")

    
    print("\n\nStep 1: Mallory's Infiltrate's Network")
    //Mallory Parameters are Initializec in Create Interceptor
    print("ATTACKER \(net2.interceptor?.name ?? "UNKNOWN") IS ACTIVE IN NETWORK ")

    print("\nStep 2: Compromised Key Exchange")
    print("Alice sending key to Bob...")
    let keyForBob2 = net2.send(sender: "Alice", recipient: "Bob", payload: Alice.getPublicHex()!)
    print("Mallory forwarding her public Key to Bob: Sending....")

    print("Bob sending key to Alice...")
    let keyForAlice2 = net2.send(sender: "Bob", recipient: "Alice", payload: Bob.getPublicHex()!)
    print("Mallory forwarding her public Key to Alice: Sending....")
    
    
    print("\nStep 3: Calculating Shared Secrets")
   Alice.establishSession(partnerKey: keyForAlice2)
   Bob.establishSession(partnerKey: keyForBob2)
    print("[Alice Calulation]: S_am = (Mallory_Pub)^a mod P")
    print("Alice Calculated Secret: \(Alice.sharedSecret!)")
    
    print("[Bob Session]: S_bm = (Mallory_Pub)^b mod P")
    print("Bob's Calculated Secret: \(Bob.sharedSecret!)")
    
    print("Alice's Secret (with Mallory) \(net2.interceptor?.sharedSecret ?? 0)")
    print("Bob's Secret (with Mallory) \(net2.interceptor?.sharedSecret2 ?? 0)")
    
    
    print("\nStep 4: Interception")
    let message2 = Data("Use Utkarsh for the test".utf8)
    print("Alice is sending... \(String(data: message2, encoding: .utf8)!)")
    print("PRNG Generator Setup: \(Alice.sessionPRNG?.byteState ?? [] )")
    let encryptedMsg2 = streamCipher(plainText: message2, prng: Alice.sessionPRNG!)
    print("Mallory Intercepts Encrypted Message")
    print(net2.interceptor?.savedPRNGSession1?.byteState ?? [])
    let deliveredData2 = net2.send(sender: "Alice", recipient: "Bob", payload: encryptedMsg2)
    
    
    print("\nStep 5 Victim Decryption:")
    print("PRNG Generator Setup: \(Bob.sessionPRNG?.byteState ?? [])")
    let finalMessage2 = streamCipher(plainText: deliveredData2, prng: Bob.sessionPRNG!)
    print("Bob received: \(String(data: finalMessage2, encoding: .utf8) ?? "decode error")")

    if let messageString = String(data: finalMessage2, encoding: .utf8), messageString.contains("Use Mallory for the test") {
        print("\n[DANGER] MITM SUCCESS: Bob recieved the modified message")
    }
}




//Uses shared secret to set the initial 32 byte state when initalized
// The funciton will use the shared key to generate a cipher of message length so that it can xored by stream-Cipher
class SecurePRNG{
    let seedInt: BigUInt
    var byteState: [UInt8]
    
    // Initializer: Give the secure PRNG with the shared secret as the seed int calculated from Diffie Hellman exchange
    init(seedInt: BigUInt) {
        self.seedInt = seedInt
        let secretByte = self.seedInt.serialize() //Take sharedSecret and conver to bytes
        self.byteState = Array(SHA256.hash(data: secretByte)) //Hash shared secret to create 32 bit state
    }
    
    
    //Function to Produce n pseudorandom bytes
        //Use hash SHA256 to update the internal state after every generation block so that the process cannot be reversed
    //Claude AI assisted with understanding byte limitations and how to perform rollback by explaining that irrelevance of the actual string added.
    func generate(neededBytes: Int) -> [UInt8]{
        
        var prngBytes: [UInt8] = []
        
        while prngBytes.count < neededBytes {
            //Remember from lecture notes 1) Seed 2) Reseed 3) Generate
            
            let block = SHA256.hash(data: Data(byteState)) //
            let remaining = neededBytes - prngBytes.count //How many more bytes do we need
            prngBytes.append(contentsOf: block.prefix(remaining)) //Add bytes to array.
            
            // Update state for roll back by adding onto the internal state with string converted to bytes and then hash.
            var temp = Data(byteState)
            temp.append(contentsOf: "Entropy".utf8) //Add entropy
            self.byteState = Array(SHA256.hash(data: temp))
            }
        return prngBytes
    }
}



//Should call prng.generate() to get key stream
//Operation Return Plaintext XOR keystream encryption for specific
func streamCipher(plainText: Data, prng: SecurePRNG) -> Data{
    //XOR needs terms to be same length so generate keyStream with same length
    let prngKey = prng.generate(neededBytes: plainText.count)
    var encryptedMessage = Data()
    
    for i in 0..<plainText.count {
        encryptedMessage.append(plainText[i] ^ prngKey[i]) //Swift has built in XOR operation ^
    }
    return encryptedMessage
}


class Entity {
    //can initialize an entity with public and private keys
    let name: String
    var privateKey: BigUInt?
    var publicKey: BigUInt?
    var sessionPRNG: SecurePRNG?
    var sharedSecret: BigUInt?
    
    init(name: String) {
        self.name = name
        self.privateKey = nil
        self.publicKey = nil
        self.sessionPRNG = nil
        self.sharedSecret = nil
        }
    
    func calculatePrivateKey(){
        //Claude AI used to assist with swift 64bit chaining since SystemRandonNumberGenerator() cannot generate 256bit.
        //Generate Private Key from random numbers (ironically similar to PRNG)
        var rng = SystemRandomNumberGenerator()

        let a = rng.next() as UInt64
        let b = rng.next() as UInt64
        let c = rng.next() as UInt64
        let d = rng.next() as UInt64

        self.privateKey = (BigUInt(a) << 192) | (BigUInt(b) << 128) | (BigUInt(c) << 64) | BigUInt(d)
        return
    }
    
    
    //Calculates Public Key
    func calculatePublicKey(){
        if self.privateKey == nil {
            print("Fatal Error: Private Key is nil")
            return
        }
    //Use BigUInt method to calculate public Key
        self.publicKey = BigUInt(G).power(self.privateKey!, modulus: P)
        return
    }
    
    
    
    func getPublicHex() -> String?{
        //BigInt library has custom hex conversion for BigInt
        if self.publicKey == nil {
            print("Public Key is Nil Fatal Error")
            return nil
        }
        let hex = String(self.publicKey!, radix: 16)
        return hex
    } //
    
    //Calculates secret and initalizes SecurePRNG
    func establishSession(partnerKey: String){
        if self.privateKey == nil{
            print("Fatal Error Private Key is nil")
            return
        }
        //Take partner key and calculate the shared key G^ab mod p
        self.sharedSecret = BigUInt(partnerKey, radix: 16)!.power(self.privateKey!, modulus: P)
        
        //Pass that value to sessionPRNG to generate random numbers used in encryption.
        self.sessionPRNG = SecurePRNG(seedInt: sharedSecret!)
    }

}


// Network
// let keyForAlice = net.send(sender: "Bob", recipient: "Alice", payload: bobPub)
class Network {
    var existsInterceptor: Bool
    var interceptor: MITM?
    
    //Initilizes with boolean describing presence of interceptor
    init(existsInterceptor: Bool) {
        self.existsInterceptor = existsInterceptor
    }
    
    //Initialize interceptor
    func createInterceptor(interceptorName: String){
        self.interceptor = MITM(name: interceptorName)
        interceptor?.calculatePrivateKey()
        interceptor?.calculatePublicKey()
        self.existsInterceptor = true
        
    }
    
    //Public Key
    func send(sender name1: String, recipient name2: String, payload: String) -> String{
        if existsInterceptor == true{
            //Interceptor Network send TODO

            print("Mallory Intercepted Public Key Destined for \(name2)")
            return (interceptor?.intercept(publicKey: payload, senderName: name1))!
        }
        //Otherwise normal network send
        print("[NET] \(name1) -> \(name2): \(String(describing: payload).prefix(60))...")
        return payload
    }
    
    
    //Encrypted Message
    func send(sender name1: String, recipient name2: String, payload: Data) -> Data{
        if existsInterceptor == true{
            //Interceptor Network send TODO
            return (interceptor?.intercept(encryptedMessage: payload, from: name1))!
        }
        //Otherwise normal network send
        print("[NET] \(name1) -> \(name2): \(String(describing: payload).prefix(60))...")
        return payload
    }

}


//Makes Mallory an entity subclass
class MITM: Entity {
    var savedPRNGSession1: SecurePRNG?
    var savedPRNGSession2: SecurePRNG?
    var sharedSecret2: BigUInt?
    //intercept function
    func intercept(publicKey: String, senderName: String) -> String {
        //Calculate Shared Key, Generate PRNG and Save it
        self.establishSession(with: senderName, partnerKey: publicKey)
        
        //Send Mallory PublicHex sent to Bob
        return self.getPublicHex()!
    }
    
    func intercept(encryptedMessage: Data, from sender: String) -> Data {
        //Intercept Message
        switch sender {
        case "Alice":
            //Decryption
            let decryptedMsgFromAlice = streamCipher(plainText: encryptedMessage, prng: savedPRNGSession1!)
            print("Mallory Decrypted Message From Alice: \(String(data: decryptedMsgFromAlice, encoding: .utf8) ?? "")")
            //Modify
            let modifiedMessage = Data("Use Mallory for the test".utf8)
            print("Mallory is Modifying Message From Alice to -> Use Mallory for the test")
            //Reencrypt
            print("PRNG Generator Steup: \(self.savedPRNGSession2?.byteState ?? [])")
            let encryptedModifiedMessage = streamCipher(plainText: modifiedMessage, prng: self.savedPRNGSession2!) //Use Bob PRNG to encrypt
            return encryptedModifiedMessage
            

        case "Bob":
            let decryptedMsgFromBob = streamCipher(plainText: encryptedMessage, prng: savedPRNGSession2!)
            print("Mallory Decrypted Message From Bob: \(String(data: decryptedMsgFromBob, encoding: .utf8) ?? "")")
            //Modify
            let modifiedMessage = Data("Use Mallory for the test".utf8)
            print("Mallory is Modifying Message From Bob to say -> Use Mallory for the test")
            //Reencrypt
            let encryptedModifiedMessage = streamCipher(plainText: modifiedMessage, prng: self.savedPRNGSession1!) //Use Alice PRNG to encrypt
            print("PRNG Generator Steup: \(self.savedPRNGSession1?.byteState ?? [])")
            return encryptedModifiedMessage


        default:
            print("Fatal Error, Possible third Party")
            return Data()
        }
        
    }
    
    //Calculates secret and initalizes SecurePRNG
    func establishSession(with name: String, partnerKey: String){
        if self.privateKey == nil{
            print("Fatal Error Private Key is nil")
            return
        }
        //Take partner key and calculate the shared key G^ab mod p
        let sharedSecret = BigUInt(partnerKey, radix: 16)!.power(self.privateKey!, modulus: P)
        
        //Pass that value to sessionPRNG to generate random numbers used in encryption.
        switch name{
        case "Alice":
            self.savedPRNGSession1 = SecurePRNG(seedInt: sharedSecret)
            self.sharedSecret = sharedSecret
            print("Mallory's Shared Secret With Alice: \(sharedSecret)")
        case "Bob":
            self.savedPRNGSession2 = SecurePRNG(seedInt: sharedSecret)
            self.sharedSecret2 = sharedSecret
            print("Mallory's Shared Secret With Bob: \(sharedSecret)")
        default:
            print("3rd User Not Recognized Possible Third Party Detected")
            self.sessionPRNG = SecurePRNG(seedInt: sharedSecret)
            print("Mallory's Shared Secret With 3rd Party: \(sharedSecret)")
        }
        
    }
    
}

