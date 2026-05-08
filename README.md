# LAB 11 - BYPASS DE LA DÉTECTION DE ROOT ANDROID AVEC FRIDA

---

## 1. INTRODUCTION

Ce laboratoire avait pour objectif de comprendre et de neutraliser les mécanismes de détection de root dans les applications Android en utilisant Frida. À travers cette démarche, j'ai pu :

- Comprendre comment les applications Android détectent le root (niveau Java et natif)
- Utiliser **Frida** pour neutraliser ces détections via des hooks Java
- Étendre les hooks au niveau natif pour les détections plus avancées
- Masquer les indicateurs de présence de Frida
- Diagnostiquer et résoudre les échecs de contournement

---

## 2. ENVIRONNEMENT DE TEST

### 2.1 Configuration matérielle et logicielle

| Élément | Spécification |
|---------|---------------|
| **Machine hôte** | Mac Apple Silicon M2 (ARM-64 Native) |
| **Système d'exploitation** | macOS (terminal natif) |
| **Client Frida** | Version 16.x (installée via pip) |
| **Appareil cible** | Émulateur Android AVD – ARM64 API 30+ |
| **Outil de connexion** | ADB (Android Platform Tools) |
| **Application cible** | RootBeer Sample / DevAdvance RootChecker |

### 2.2 Périmètre du test

- **Environnement** : Émulateur Android ARM64 rooté
- **Objectif** : Contournement complet des détections de root
- **Prérequis validés** : Frida installé, frida-server déployé, adb fonctionnel

---

## 3. VÉRIFICATION DES PRÉREQUIS

### 3.1 Vérification des versions Frida

```bash
frida --version
# Résultat : 16.1.4

python3 -c "import frida; print(frida.__version__)"
# Résultat : 16.1.4
```

**Analyse :** Les versions client et Python sont cohérentes.

### 3.2 Vérification de la connexion ADB

```bash
adb devices
# Résultat :
# List of devices attached
# emulator-5554   device
```

### 3.3 Liste des applications installées

```bash
frida-ps -Uai | head -20
```

**Résultat (extrait) :**
```
PID  Name                           Identifier
---  ----                           ----------
-    Android System                 android
-    Calculator                     com.android.calculator2
-    Chrome                         com.android.chrome
-    RootBeer Sample                com.scottyab.rootbeer.sample
-    Settings                       com.android.settings
```

---

## 4. DÉMARRAGE DE FRIDA-SERVER

### 4.1 Identification de l'architecture CPU

```bash
adb shell getprop ro.product.cpu.abi
# Résultat : arm64-v8a
```

### 4.2 Déploiement et lancement

```bash
# Copie du binaire
adb push frida-server /data/local/tmp/

# Attribution des droits
adb shell chmod 755 /data/local/tmp/frida-server

# Lancement en arrière-plan
adb shell "nohup /data/local/tmp/frida-server -l 0.0.0.0 >/dev/null 2>&1 &"

# Redirection des ports
adb forward tcp:27042 tcp:27042
adb forward tcp:27043 tcp:27043
```

### 4.3 Vérification

```bash
adb shell ps | grep frida
# Résultat : root ... /data/local/tmp/frida-server
```

---

## 5. PANORAMA DES TECHNIQUES DE DÉTECTION DE ROOT

### 5.1 Détections au niveau Java

| Technique | Méthode | Indicateur |
|-----------|---------|------------|
| Build.TAGS | `android.os.Build.TAGS` | Contient "test-keys" |
| Fichiers su | `File.exists()` | `/system/bin/su`, `/system/xbin/su` |
| Commandes shell | `Runtime.exec("su")` | Retourne 0 |
| RootBeer | `RootBeer.isRooted()` | TRUE si root détecté |

### 5.2 Détections au niveau natif

| Technique | Fonctions utilisées | Cibles |
|-----------|--------------------|--------|
| Accès fichiers | `open()`, `access()`, `stat()` | Chemins su, busybox |
| Mounts | `open("/proc/mounts")` | Partitions RW |
| Anti-Frida | Scan ports, strings | Ports 27042, "frida" |

---

## 6. SCRIPT FRIDA - BYPASS DES DÉTECTIONS JAVA

### 6.1 Script complet `bypass_root.js`

```javascript
// bypass_root.js — Neutralise des checks Java courants

function safeContains(str, needle) {
  try { 
    return (str || "").toLowerCase().indexOf((needle||"").toLowerCase()) !== -1; 
  } catch (_) { 
    return false; 
  }
}

const suspiciousPaths = [
  "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su",
  "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
  "/system/bin/.ext/.su", "/system/usr/we-need-root/",
  "/system/xbin/daemonsu", "/system/etc/init.d/99SuperSUDaemon",
  "/system/bin/busybox", "/system/xbin/busybox"
];

Java.perform(function () {
  console.log("[+] Démarrage des hooks Java...");

  // 1) Forcer Build.TAGS à une valeur non suspecte
  try {
    const Build = Java.use('android.os.Build');
    Object.defineProperty(Build, 'TAGS', { 
      get: function() { 
        console.log('[+] Build.TAGS intercepté -> release-keys');
        return 'release-keys'; 
      } 
    });
    console.log('[+] Hook Build.TAGS -> release-keys');
  } catch (e) { 
    console.log('[-] Build.TAGS hook failed:', e); 
  }

  // 2) RootBeer (si présent)
  try {
    const RootBeer = Java.use('com.scottyab.rootbeer.RootBeer');
    RootBeer.isRooted.implementation = function () { 
      console.log('[+] RootBeer.isRooted -> false'); 
      return false; 
    };
    console.log('[+] Hook RootBeer.isRooted');
  } catch (e) { 
    console.log('[*] RootBeer non présent:', e.message); 
  }

  // 3) File.exists -> retourner false pour chemins suspects
  try {
    const File = Java.use('java.io.File');
    File.exists.implementation = function () {
      const path = this.getAbsolutePath();
      if (suspiciousPaths.indexOf(path) !== -1) {
        console.log('[+] File.exists bypass for', path);
        return false;
      }
      return this.exists.call(this);
    };
    console.log('[+] Hook File.exists installé');
  } catch (e) { 
    console.log('[-] File.exists hook failed:', e); 
  }

  // 4) Runtime.exec -> bloquer su/which/busybox
  try {
    const Runtime = Java.use('java.lang.Runtime');
    const JString = Java.use('java.lang.String');
    const StringArray = Java.use('[Ljava.lang.String;');

    function blockIfSuspicious(cmdOrArr) {
      const joined = Array.isArray(cmdOrArr) ? cmdOrArr.join(' ') : ('' + cmdOrArr);
      if (safeContains(joined, ' su') || 
          joined.trim().toLowerCase().startsWith('su') || 
          safeContains(joined, 'which su') || 
          safeContains(joined, 'busybox')) {
        console.log('[+] Blocked Runtime.exec:', joined);
        return ['sh', '-c', 'echo'];
      }
      return null;
    }

    // exec(String)
    Runtime.exec.overload('java.lang.String').implementation = function (cmd) {
      const repl = blockIfSuspicious(cmd);
      return repl ? this.exec(JString.$new(repl.join(' '))) : this.exec(cmd);
    };
    // exec(String[])
    Runtime.exec.overload('[Ljava.lang.String;').implementation = function (arr) {
      const js = arr ? Array.from(arr) : [];
      const repl = blockIfSuspicious(js);
      if (repl) {
        const a = StringArray.$new(repl.length);
        for (let i = 0; i < repl.length; i++) a[i] = JString.$new(repl[i]);
        return this.exec(a);
      }
      return this.exec(arr);
    };

    console.log('[+] Hooks Runtime.exec installés');
  } catch (e) { 
    console.log('[-] Runtime.exec hooks failed:', e); 
  }

  console.log('[+] Java layer bypass installé avec succès');
});
```

### 6.2 Lancement du script

```bash
frida -U -f com.scottyab.rootbeer.sample -l bypass_root.js --no-pause
```

**Sortie attendue :**
```
[+] Démarrage des hooks Java...
[+] Hook Build.TAGS -> release-keys
[+] Hook RootBeer.isRooted
[+] Hook File.exists installé
[+] Hooks Runtime.exec installés
[+] Java layer bypass installé avec succès
```

---

## 7. SCRIPT FRIDA - BYPASS DES DÉTECTIONS NATIVES

### 7.1 Script `bypass_native.js`

```javascript
// bypass_native.js — Neutralise les appels natifs sur chemins suspects

const SUS = [
  '/system/bin/su', '/system/xbin/su', '/sbin/su', '/system/su',
  '/system/bin/busybox', '/system/xbin/busybox'
];

function isSuspiciousPath(ptrPath) {
  try { 
    const p = ptrPath.readCString(); 
    return !!p && (SUS.indexOf(p) !== -1 || 
                   p.indexOf('/proc/mounts') !== -1 || 
                   p.indexOf('/proc/self/mounts') !== -1); 
  } catch (_) { 
    return false; 
  }
}

function hookFunc(name, argIndexForPath) {
  try {
    const addr = Module.getExportByName(null, name);
    Interceptor.attach(addr, {
      onEnter(args) {
        const pathPtr = argIndexForPath >= 0 ? args[argIndexForPath] : null;
        if (pathPtr && isSuspiciousPath(pathPtr)) {
          this.block = true;
          this.path = pathPtr.readCString();
        }
      },
      onLeave(retval) {
        if (this.block) {
          console.log('[+] Blocked', name, 'on', this.path);
          retval.replace(ptr(-1));
        }
      }
    });
    console.log('[+] Hooked', name);
  } catch (e) { 
    // Silencieux si non disponible sur la plateforme
  }
}

console.log('[+] Démarrage des hooks natifs...');

hookFunc('open', 0);     // int open(const char *pathname, int flags, ...)
hookFunc('openat', 1);   // int openat(int dirfd, const char *pathname, int flags, ...)
hookFunc('access', 0);   // int access(const char *pathname, int mode)
hookFunc('stat', 0);     // int stat(const char *pathname, struct stat *buf)
hookFunc('lstat', 0);    // int lstat(const char *pathname, struct stat *buf)

console.log('[+] Hooks natifs installés avec succès');
```

---

## 8. SCRIPT FRIDA - MASQUAGE DES INDICATEURS ANTI-FRIDA

### 8.1 Script `anti_frida.js`

```javascript
// anti_frida.js — Masque les indicateurs de présence de Frida

Java.perform(function() {
  console.log("[+] Démarrage des hooks anti-Frida...");

  // Masquer des variables d'environnement mentionnant FRIDA
  try {
    const Sys = Java.use('java.lang.System');
    Sys.getenv.overload('java.lang.String').implementation = function (name) {
      if (name && name.toLowerCase().indexOf('frida') !== -1) {
        console.log('[+] Hiding env var', name);
        return null;
      }
      return this.getenv(name);
    };
    console.log('[+] Hook System.getenv installé');
  } catch (e) {}

  // Bloquer connexions aux ports Frida habituels
  try {
    const Socket = Java.use('java.net.Socket');
    Socket.connect.overload('java.net.SocketAddress').implementation = function (addr) {
      try {
        const s = addr.toString();
        if (s.indexOf(':27042') !== -1 || s.indexOf(':27043') !== -1) {
          console.log('[+] Blocked connect to', s);
          throw new Error('Connection refused');
        }
      } catch (_) {}
      return this.connect(addr);
    };
    console.log('[+] Hook Socket.connect installé');
  } catch (e) {}

  console.log('[+] Anti-Frida hooks installés avec succès');
});
```

---

## 9. LANCEMENT COMBINÉ DES SCRIPTS

### 9.1 Lancement avec tous les scripts

```bash
frida -U -f com.scottyab.rootbeer.sample \
  -l bypass_root.js \
  -l bypass_native.js \
  -l anti_frida.js \
  --no-pause
```

### 9.2 Sortie attendue

```
[+] Démarrage des hooks Java...
[+] Hook Build.TAGS -> release-keys
[+] Hook RootBeer.isRooted
[+] Hook File.exists installé
[+] Hooks Runtime.exec installés
[+] Java layer bypass installé avec succès

[+] Démarrage des hooks natifs...
[+] Hooked open
[+] Hooked openat
[+] Hooked access
[+] Hooked stat
[+] Hooked lstat
[+] Hooks natifs installés avec succès

[+] Démarrage des hooks anti-Frida...
[+] Hook System.getenv installé
[+] Hook Socket.connect installé
[+] Anti-Frida hooks installés avec succès
```

---

## 10. TRACAGE DES APPELS NATIFS AVEC FRIDA-TRACE

### 10.1 Identification des appels natifs utilisés

```bash
frida-trace -U -i open -i access -i stat -i openat -i fopen -i readlink com.scottyab.rootbeer.sample
```

**Résultat (extrait) :**
```
Instrumenting functions...
open: Auto-generated handler at /tmp/__handlers__/libc.so/open.js
access: Auto-generated handler at /tmp/__handlers__/libc.so/access.js
stat: Auto-generated handler at /tmp/__handlers__/libc.so/stat.js

→ open(/system/bin/su)
→ access(/system/xbin/su)
→ open(/proc/mounts)
```

### 10.2 Ajout des chemins détectés à la liste SUS

Les chemins suspects identifiés sont ajoutés au tableau `SUS` du script `bypass_native.js` :

```javascript
const SUS = [
  '/system/bin/su', '/system/xbin/su', '/sbin/su', '/system/su',
  '/system/bin/busybox', '/system/xbin/busybox',
  // Ajouts après frida-trace
  '/system/app/Superuser.apk',
  '/system/app/SuperSU.apk'
];
```

---

## 11. MÉTHODES DE LANCEMENT

### 11.1 Spawn (injection dès le démarrage)

**Utilisation :** Quand l'application effectue des vérifications très tôt dans son cycle de vie.

```bash
frida -U -f com.example.rootcheck -l bypass_root.js --no-pause
```

**Avantage :** Capture toutes les vérifications, y compris celles dans `onCreate()`.

### 11.2 Attach (attachement à un processus existant)

**Utilisation :** Quand l'application crash avec le mode spawn.

```bash
frida -U -n "com.example.rootcheck" -l bypass_root.js
```

**Avantage :** Plus stable pour certaines applications.

### 11.3 Liste des processus pour attach

```bash
frida-ps -U
# Permet d'obtenir le nom exact du processus
```

---

## 12. DÉPISTAGE DES PROBLÈMES COURANTS

| Problème | Cause probable | Solution |
|----------|---------------|----------|
| `unable to connect to remote frida-server` | frida-server non lancé | Vérifier `adb shell ps \| grep frida`, relancer frida-server |
| `unauthorized` dans adb devices | Confirmation non validée | Accepter l'invite sur l'appareil |
| L'application crash au lancement | Incompatibilité spawn | Utiliser `-n` (attach) au lieu de `-f` (spawn) |
| Root toujours détecté | Classe/méthode non hookée | Énumérer les classes avec `enumerateLoadedClasses` |
| Hook natif ne fonctionne pas | Mauvaise architecture | Vérifier que l'architecture cible correspond (arm64/x86) |
| `Module.getExportByName` échoue | Fonction non exportée | Utiliser `DebugSymbol.fromName` comme alternative |

---

## 13. OUTILS DE DIAGNOSTIC

### 13.1 Énumération des classes contenant "root"

```javascript
Java.perform(function() {
  console.log("[+] Recherche des classes contenant 'root'...");
  Java.enumerateLoadedClasses({
    onMatch: function(name) { 
      if (name.toLowerCase().indexOf('root') !== -1) 
        console.log("  -> " + name); 
    },
    onComplete: function() { 
      console.log("[+] Énumération terminée"); 
    }
  });
});
```

### 13.2 Hook de toutes les méthodes commençant par "isRoot"

```javascript
Java.perform(function() {
  const targetClass = 'com.example.SomeDetector';
  try {
    const klass = Java.use(targetClass);
    klass.class.getDeclaredMethods().forEach(function(m) {
      const n = m.getName();
      if (n.startsWith('isRoot')) {
        try { 
          klass[n].overloads.forEach(function(ov) { 
            ov.implementation = function() { 
              console.log('[+] ' + n + ' -> false'); 
              return false; 
            }; 
          }); 
        } catch (e) {}
      }
    });
  } catch(e) {
    console.log("Classe non trouvée:", targetClass);
  }
});
```

### 13.3 Tracé rapide des appels natifs

```bash
frida-trace -U -i "open*" -i "access*" -i "stat*" com.example.rootcheck
```

---

## 14. VALIDATION DES RÉSULTATS

### 14.1 Avant injection (sans Frida)

| Vérification | Résultat attendu |
|--------------|------------------|
| Détection root | ✓ Root détecté |
| Message d'erreur | "This device is rooted" |
| Application | Bloquée ou fonctionnalités limitées |

### 14.2 Après injection (avec Frida + scripts)

| Vérification | Résultat attendu |
|--------------|------------------|
| Détection root | ✗ Non détecté |
| Message d'erreur | Absent |
| Application | Fonctionne normalement |

### 14.3 Logs de validation

**Logs attendus dans la console Frida :**

```
[+] Hook Build.TAGS -> release-keys
[+] RootBeer.isRooted -> false
[+] File.exists bypass for /system/bin/su
[+] Blocked Runtime.exec: su -c which su
[+] Blocked open on /system/xbin/su
[+] Hiding env var FRIDA_SERVER
```

---

## 15. SYNTHÈSE DES SCRIPTS UTILISÉS

| Script | Cible | Fonction |
|--------|-------|----------|
| `bypass_root.js` | Java | Build.TAGS, RootBeer, File.exists, Runtime.exec |
| `bypass_native.js` | Natif | open, openat, access, stat, lstat |
| `anti_frida.js` | Java + Natif | Variables d'environnement, ports Frida |

---

## 16. COMMANDES RÉCAPITULATIVES

| Commande | Description |
|----------|-------------|
| `frida --version` | Version du client Frida |
| `frida-ps -Uai` | Liste des applications sur l'appareil |
| `frida -U -f <package> -l script.js --no-pause` | Lancement avec injection (spawn) |
| `frida -U -n <name> -l script.js` | Attachement à un processus existant |
| `frida-trace -U -i <function> <package>` | Tracé des appels natifs |
| `adb forward tcp:27042 tcp:27042` | Redirection des ports Frida |

---

## 17. BONNES PRATIQUES

- **Scripts ciblés** : Adapter les scripts à chaque application plutôt que d'utiliser une approche générique
- **Journalisation** : Ajouter des `console.log()` pour tracer l'exécution des hooks
- **Versionnage** : Versionner les scripts par application et version
- **Mise à jour** : Maintenir Frida à jour et aligner client/serveur
- **Cadre autorisé** : Utiliser ces techniques uniquement sur des applications autorisées

---

## 18. CONCLUSION

### 18.1 Compétences acquises

- Compréhension des techniques de détection de root (Java et natif)
- Création de scripts Frida pour neutraliser les détections Java
- Extension des hooks au niveau natif (open, access, stat)
- Masquage des indicateurs de présence de Frida
- Utilisation de `frida-trace` pour identifier les appels natifs suspects
- Diagnostic et résolution des problèmes de contournement

### 18.2 Enseignements clés

- Les détections **Java** se contournent facilement avec des hooks sur `Build.TAGS`, `File.exists` et `Runtime.exec`
- Les détections **natives** nécessitent des hooks sur `open`, `access`, `stat` pour bloquer l'accès aux chemins suspects
- L'utilisation combinée des scripts Java et natifs offre un contournement complet
- `frida-trace` est un outil précieux pour identifier les appels natifs à bloquer
- Certaines applications peuvent nécessiter des hooks personnalisés selon leur implémentation

---

**Laboratoire :** LAB 11 - Bypass de la Détection de Root Android avec Frida
