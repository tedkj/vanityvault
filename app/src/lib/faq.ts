// The in-app FAQ. Plain words; every claim here is something the app really does.
export type Faq = { title: string; items: { q: string; a: string[] }[] }[];

export const FAQ: Faq = [
  {
    title: 'Getting started',
    items: [
      {
        q: 'What does VanityVault do?',
        a: [
          'It finds a Solana address that starts or ends with a word you choose, like one ending in “moon”. Every address has a private key, the secret that controls it. The app makes new keys on your own PC, keeps the one whose address matches and saves it in your vault, an encrypted file on your PC.',
          'On a good graphics card it tries millions of keys per second. Without a suitable graphics card it runs on the processor, which is much slower.',
        ],
      },
      {
        q: 'Who made it, and is it really free?',
        a: [
          'Ted K. Johansen, a developer in Norway. And yes, it’s free: the app and VanityCloud (the optional online backup) cost nothing. No ads, no tracking, and you don’t need an account or email to use the app.',
          'The code is open source on GitHub, so anyone can read it or build it themselves.',
        ],
      },
      {
        q: 'Does it touch my wallet or my money?',
        a: [
          'No. VanityVault never connects to Solana, can’t see balances and can’t send or sign anything. It never asks for your wallet or your recovery phrase and has nowhere to type one. Anyone who asks for your recovery phrase “for VanityVault” is a scammer.',
          'The app goes online for two things, and only if you choose them: VanityCloud, the backup, and sharing your graphics card’s speed from the Engine window. Either way it shows you the exact message before it sends it. (Two requests that carry no data are not shown, fetching your backup’s list and signing out, and you can tick “stop showing these” for the backup until the vault locks.)',
        ],
      },
      {
        q: 'Is a vanity address as safe as a normal one?',
        a: [
          'Yes. It’s the same kind of key any wallet makes, from strong randomness. The app just throws keys away until one matches, and separate code double-checks every find.',
          'Some early vanity tools did get people robbed, because they took shortcuts with randomness. VanityVault takes none: on the processor every key is its own draw from Windows’ secure random source, on the graphics card every batch of keys comes from a fresh random key from that same source, and the code is open for anyone to check.',
        ],
      },
      {
        q: 'How do I install it, and why does Windows warn me?',
        a: [
          'Just run the installer. You need Windows 10 or 11, but no admin rights. VanityVault is new, so Windows may show “Windows protected your PC” for a while. Click “More info”, check that the publisher reads “Open Source Developer Ted Kenneth Johansen” (the certificate’s standard wording of the maker’s full name), then click “Run anyway”.',
          'If it says “Unknown publisher”, don’t run it. It’s not the real installer.',
        ],
      },
    ],
  },
  {
    title: 'Finding your word',
    items: [
      {
        q: 'How long will my word take?',
        a: [
          'The app shows an estimate before you start. As a rough guide on a fast graphics card, a word at the end of the address takes seconds with 5 characters, minutes with 6, hours with 7 and over a week with 8.',
          'The same word at the start usually takes about 17 times longer. Words that begin with a digit from 2 to 9 or a capital A to H are the exception: they are easier at the start. Turning on “Any case” speeds things up, but the result may come out mixed, like “MooN”.',
        ],
      },
      {
        q: 'Which letters or numbers can’t I use?',
        a: [
          'Four: 0 (zero), O (capital o), I (capital i) and l (lowercase L). Solana addresses never contain them, and the app tells you if your word has one. With “Any case” on, those letters still work in your word: an l comes out as a capital L, and an o or i stays lowercase.',
        ],
      },
      {
        q: 'Can I hunt for several words at once?',
        a: ['Yes. The hunt list searches for up to 5000 words at once and saves each find to your vault as it comes in.'],
      },
      {
        q: 'How is hunt speed measured?',
        a: [
          'The large number updates once a second and averages about eight seconds of work. The GPU reports full batches, so the app measures the time between completed batches. The total tried keeps updating four times a second.',
          'Hover over the speed to compare time with this window in focus and time in the background. Each average appears after five seconds of work in that state. Starting a hunt, switching the GPU effort or moving between CPU and GPU resets the comparison. Other apps using the graphics card can affect either number.',
        ],
      },
      {
        q: 'Why keep VanityVault in focus during GPU timing?',
        a: [
          'Switching windows or running a game or render can affect the speed. During the first hunt or a retune, switching windows restarts timing when you return. If there is no result after two minutes, the app carries on timing in the background: the two builds take turns, so other work slows both of them about equally. Your hunt never stops for this.',
          'To share a speed, stop the hunt and choose Benchmark GPU in the Engine window. Keep VanityVault in front for 5 seconds of warmup and 15 seconds of measurement. Leaving the window discards the test and lets you retry.',
          'The benchmark uses Maximum with a fixed pattern and no list. It saves no keys and leaves your own effort setting unchanged. Only a fresh result can be shared. You see the exact message before you decide whether to send it.',
        ],
      },
      {
        q: 'Effort: should I choose Normal or Maximum?',
        a: [
          'Effort is how hard the graphics card works. Choose Normal if you’re using the PC while it hunts. The graphics card works in shorter batches to keep the desktop responsive. Maximum uses larger batches for speed and may use more power. Stop waits for the current batch to finish.',
          'Once the graphics card is ready, you can switch in the Engine panel on the left, even during a hunt. VanityVault remembers your choice on this PC.',
        ],
      },
      {
        q: 'Why does the app say it’s setting up my graphics card?',
        a: [
          'It’s a one-time setup of about 2 to 4 minutes, the first time you hunt after a new graphics driver (the software for your graphics card, which Windows updates now and then). You can hunt in the meantime: it starts on the processor and moves to the graphics card by itself.',
        ],
      },
      {
        q: 'Can I turn my current address into a vanity one?',
        a: ['No. A vanity address is always a brand-new address. To use it, move your funds to it like you would to any other address.'],
      },
    ],
  },
  {
    title: 'Your keys and the vault',
    items: [
      {
        q: 'What do I need to write down?',
        a: [
          'For the vault: your vault password and vault recovery key. If you use VanityCloud, also your username, VanityCloud password and VanityCloud recovery key.',
          'The app stores no password and no recovery key, and nobody can reset them for you. A lost recovery key is the one thing you can replace yourself, as long as you still know the password that goes with it. Keep them somewhere safe, away from your PC.',
        ],
      },
      {
        q: 'Where are my keys kept?',
        a: [
          'In your vault: one encrypted file on your PC, locked with your vault password. When you create it, the app shows your vault recovery key once. Write it down or print it: it’s how you get back in if you forget your vault password.',
          'Your keys only ever leave your PC locked, and only if you use VanityCloud.',
        ],
      },
      {
        q: 'How do I use my new address in Phantom or Solflare?',
        a: [
          'In the Vault, choose “show secret key”, copy it and use “import private key” in your wallet. The app keeps the copied key out of Windows clipboard history and clears it from the clipboard after 30 seconds, unless you have copied something else since.',
          'Important: your wallet’s recovery phrase does not back up an imported key. Lose that device and the recovery phrase won’t bring this address back, so keep it in your vault or VanityCloud too.',
          'Anyone who sees this key can take everything in the address. Never paste it into a website or chat, never show it on a screen share and never give it to “support”.',
          'Developers: “save key file” puts a Solana keypair file in your Downloads folder. That file is a full copy of the key, so move it somewhere safe or delete it.',
        ],
      },
      {
        q: 'I forgot my vault password. What now?',
        a: [
          'Use your vault recovery key to set a new vault password. The app doesn’t store either one, so nobody can reset it for you, not even the maker. If you lose both, the keys in the vault are gone for good. Copies in VanityCloud or in a wallet aren’t affected.',
          'To carry on without them, choose “Lost both? Start a new vault” on the recovery screen. The old file is not deleted, only renamed.',
        ],
      },
      {
        q: 'I lost my recovery key, or someone saw it. What now?',
        a: [
          'Make a new one: at the bottom of the Vault for your vault recovery key, or under Account in the Backup tab for your VanityCloud recovery key. It takes the password that goes with it. The old key then no longer opens the vault you use now, or no longer works for your VanityCloud account.',
          'Copies of the vault file from before that still open with the old vault recovery key, so keep it if you have a copy you may need. If someone else may have both the old key and such a copy, make a new vault and move your funds to fresh keys.',
        ],
      },
      {
        q: 'What happens to my keys if my PC dies?',
        a: [
          'They’re safe only if a copy exists somewhere other than that PC: in VanityCloud, in a wallet on another device (like your phone), or in a key file you stored elsewhere. With no copy off the PC, the keys are gone, so set up a backup early.',
        ],
      },
      {
        q: 'Will uninstalling delete my keys?',
        a: ['No. Uninstalling keeps your vault, so if you reinstall, your keys are right where you left them.'],
      },
    ],
  },
  {
    title: 'The online backup (VanityCloud)',
    items: [
      {
        q: 'Can I get my keys on another PC?',
        a: [
          'Yes, with VanityCloud, the free and optional online backup. Install VanityVault on the other PC, make a vault there, sign in under Backup with your VanityCloud username and VanityCloud password (or VanityCloud recovery key), and restore.',
          'New finds aren’t uploaded by themselves unless you turn on “Back up missing keys automatically” in the Backup tab. That sends the keys the backup lacks, older ones included, for as long as they fit in the 1,000 an account holds. It leaves out keys you removed from VanityCloud on this PC: back one up yourself in the Vault, and it counts again. Without automatic backup, back up again after you find something. Your VanityCloud password and VanityCloud recovery key are separate from your vault password and vault recovery key, so one never opens the other.',
        ],
      },
      {
        q: 'Can the maker or VanityCloud see my keys?',
        a: [
          'No. The app locks each key on your PC before uploading it, with a key that only your VanityCloud password (or your VanityCloud recovery key) can unlock, and that password never leaves your PC. The VanityCloud server only gets locked boxes it can’t open.',
          'You don’t have to take anyone’s word for it: the code is open, the app shows you every message with your data in it, byte for byte, before sending it, and the website shows a real account exactly as the server stores it.',
        ],
      },
      {
        q: 'What if VanityCloud gets hacked or shuts down?',
        a: [
          'A hacker would get usernames and locked boxes, nothing readable. To open a box they’d have to guess your VanityCloud password, and the app makes every guess deliberately slow, which is why it insists on a strong one (don’t reuse a password from anywhere else). If anyone changes a box, the app refuses it, so nobody can slip you a fake key.',
          'And if VanityCloud ever shuts down, every key that is in the vault on your PC is still there. The backup is a spare copy: a key you kept only in VanityCloud would be gone, so restore those to a PC you keep.',
        ],
      },
      {
        q: 'How much does VanityCloud keep, and for how long?',
        a: [
          'Up to 1,000 keys per account. You choose which ones go. The one exception is automatic backup, if you turn it on: it sends the keys the backup lacks by itself. A key you removed from VanityCloud on this PC is not sent again unless you back it up yourself (that holds for the account it was removed from: forgetting, deleting or switching the account starts afresh), and when the keys it would send no longer all fit in the account, the batches that fit (200 keys each) are stored and the rest stay on this PC: the Vault shows which, and you pick what else goes. Locking the vault signs the backup out, so after a lock it carries on when you sign in again.',
          'An account nobody signs in to for 24 months is deleted, with everything in it. Every sign-in starts the 24 months again. The vault on your PC is never touched.',
        ],
      },
      {
        q: 'I forgot my VanityCloud password. What now?',
        a: [
          'Use your VanityCloud recovery key to set a new VanityCloud password. If you lose both, nobody can open the online copy, not even the maker. The vault on your PC isn’t affected.',
          'There’s no reset email either: VanityCloud never asks for your email (it won’t even accept one as a username), so write your username down too. Your vault remembers which VanityCloud account it belongs to, so on this PC the app fills in the username for you, and sends you back to that account instead of letting you make a second one by mistake.',
        ],
      },
    ],
  },
  {
    title: 'Staying safe',
    items: [
      {
        q: 'Are there scams I should watch for?',
        a: [
          'Yes, lookalike addresses. Scammers create addresses that start and end like yours, betting you’ll only check your word, which is exactly what a vanity word tempts you to do. Always check the whole address before you send anything.',
        ],
      },
      {
        q: 'Why not just buy a vanity address?',
        a: [
          'Because whoever made it has seen its private key and could take anything you put in it, today or years from now. VanityVault makes the key on your own PC, so you’re the only one who ever sees it.',
        ],
      },
    ],
  },
];
