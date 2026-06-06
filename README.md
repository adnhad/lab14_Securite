# Bypass Root Detection avec Frida

## Objectif

Ce rapport presente une analyse de **bypass de detection root** avec **Frida** sur une application Android de laboratoire.

L'objectif est de montrer comment preparer `frida-server`, injecter un script JavaScript dans une application Android, tester l'instrumentation Java, puis mettre en place des hooks pour contourner des controles de root.

> Ce travail est realise uniquement dans un environnement de test autorise.

## Informations generales

| Element | Valeur |
|---|---|
| Application cible | DIVA |
| Package Android | `jakhar.aseem.diva` |
| Outil principal | Frida |
| Version visible | `17.10.0` |
| Device | Android Emulator 5554 |
| Architecture | Android x86 |
| Shell | PowerShell |
| Scripts visibles | `hello.js`, `hello_native.js` |

## 1. Lancement de frida-server sur Android

![Lancement de frida-server](images/1.png)

La premiere capture montre le lancement de `frida-server` depuis PowerShell avec `adb shell` :

```bash
adb shell "/data/local/tmp/frida-server-17.10.0-android-x86 -l 0.0.0.0"
```

Le binaire `frida-server` se trouve dans :

```text
/data/local/tmp/
```

L'option `-l 0.0.0.0` indique que le serveur ecoute sur toutes les interfaces disponibles. Cela permet a Frida, lance depuis la machine Windows, de communiquer avec le processus Android.

Cette etape est indispensable : sans `frida-server` actif sur le device ou l'emulateur, les commandes Frida cote PC ne peuvent pas s'attacher aux applications Android.

## 2. Test minimal avec Java.perform

![Script Java.perform minimal](images/2.png)

Cette capture montre un script JavaScript tres simple :

```javascript
Java.perform(function () {
  console.log("[+] Script injecte: Java.perform OK");
});
```

Le role de ce script est de verifier que :

- Frida peut injecter un script dans l'application ;
- le runtime Java Android est accessible ;
- `Java.perform()` fonctionne correctement ;
- les logs du script remontent dans le terminal.

Ce test est volontairement minimal. Il ne modifie pas encore le comportement de l'application, mais il confirme que l'environnement d'instrumentation est pret.

## 3. Injection du script dans l'application DIVA

![Injection du script Frida](images/3.png)

La capture montre l'execution de Frida avec la commande :

```bash
frida -U -f jakhar.aseem.diva -l "C:\Users\ORIGINAL\Desktop\hello.js"
```

Explication des options :

| Option | Description |
|---|---|
| `-U` | Utilise le device USB ou l'emulateur Android connecte |
| `-f jakhar.aseem.diva` | Lance l'application cible par son package |
| `-l hello.js` | Charge le script JavaScript a injecter |

Frida affiche ensuite :

```text
Connected to Android Emulator 5554
Spawning `jakhar.aseem.diva`...
Spawned `jakhar.aseem.diva`. Resuming main thread!
```

Le message important est :

```text
[+] Frida Java.perform OK
```

Cela confirme que le script `hello.js` est bien injecte et que `Java.perform()` est execute correctement dans le contexte de l'application.

## 4. Script de bypass Java contre les controles root

![Script de bypass Java](images/4.png)

Cette capture montre une version plus avancee du script Frida. Le code prepare une liste de chemins suspects :

```javascript
const suspiciousPaths = [
  "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su",
  "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
  "/system/bin/busybox", "/system/xbin/busybox"
];
```

Ces chemins sont souvent verifies par les applications Android pour detecter un appareil roote.

Le script utilise ensuite :

```javascript
Java.perform(function () {
  ...
});
```

afin d'executer les hooks dans le contexte Java Android.

### Hook de `Build.TAGS`

Le script tente de modifier la propriete :

```text
android.os.Build.TAGS
```

En environnement roote ou de test, cette valeur peut contenir :

```text
test-keys
```

Le script force alors une valeur plus propre :

```text
release-keys
```

Objectif :

```text
Build.TAGS -> release-keys
```

Cela permet de masquer un indicateur classique d'environnement modifie.

### Hook de RootBeer

Le script tente aussi d'utiliser la classe :

```text
com.scottyab.rootbeer.RootBeer
```

Si RootBeer est present dans l'application, le script force certaines methodes a retourner `false`, par exemple :

```javascript
RB.isRooted.implementation = function() {
  console.log("[+] RootBeer.isRooted -> false");
  return false;
};
```

Le principe est simple :

| Methode originale | Resultat apres hook |
|---|---|
| `isRooted()` retourne `true` | `isRooted()` retourne `false` |
| detection de BusyBox positive | detection de BusyBox negative |
| detection root active | detection root contournee |

Si RootBeer n'est pas present, le script affiche un message indiquant que la classe n'a pas ete trouvee.

## 5. Tentative de bypass natif avec hello_native.js

![Execution du script natif](images/5.png)

La capture montre une deuxieme tentative avec un script nomme :

```text
hello_native.js
```

La commande utilisee est :

```bash
frida -U -n "Diva" -l "C:\Users\ORIGINAL\Desktop\hello_native.js"
```

Ici, Frida s'attache a une application deja lancee avec l'option :

```bash
-n "Diva"
```

Contrairement a `-f`, qui lance l'application par son package, `-n` s'attache a un processus existant par son nom.

Frida confirme la connexion :

```text
Connected to Android Emulator 5554
Attaching...
[+] Script charge
```

Mais une erreur apparait ensuite :

```text
TypeError: not a function
at <eval> (C:\Users\ORIGINAL\Desktop\hello_native.js:3)
```

Cette erreur indique qu'une fonction appelee dans le script n'existe pas, n'est pas disponible dans ce contexte, ou est mal referencee. Le script est donc charge, mais il echoue pendant son execution.

## 6. Script natif pour bloquer les chemins suspects

![Script natif Frida](images/6.png)

Cette capture montre une logique de bypass native.

Le script declare d'abord une liste de chemins suspects :

```javascript
const SUS = [
  "/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/su",
  "/system/bin/busybox", "/system/xbin/busybox"
];
```

Ensuite, une fonction verifie si un chemin est suspect :

```javascript
function isSus(ptrPath) {
  try {
    const p = ptrPath.readCString();
    return !!p && (SUS.indexOf(p) !== -1 || p.includes("/proc/mounts") || p.includes("/proc/self/mounts"));
  } catch (_) {
    return false;
  }
}
```

Le script prepare aussi une fonction `hookLibc()` qui cherche des exports natifs dans `libc.so` :

```javascript
const libc = Process.pointerSize === 8 ? "libc.so" : "libc.so";
const addr = Module.findExportByName(libc, name) || Module.findExportByName(null, name);
```

Le but est d'intercepter des fonctions natives comme :

- `access`
- `stat`
- `fopen`
- `open`
- autres fonctions utilisees pour verifier l'existence de fichiers

Lorsqu'un chemin suspect est detecte, le script bloque le resultat :

```javascript
retval.replace(ptr(-1));
```

Cela simule un echec d'acces au fichier. Par exemple, si l'application cherche :

```text
/system/bin/su
```

le hook peut faire croire que ce fichier n'existe pas.

## Difference entre hooks Java et hooks natifs

| Type de hook | Cible | Exemple | Role |
|---|---|---|---|
| Hook Java | Classes Android / Java | `android.os.Build`, `RootBeer` | Modifier les methodes Java |
| Hook natif | Fonctions C / libc | `access`, `open`, `stat` | Masquer les fichiers root |

Les deux approches sont complementaires.

Une application peut detecter le root via du code Java, mais aussi via des appels natifs. Pour un bypass plus robuste, il est donc utile de couvrir les deux niveaux.

## Resume des captures

| Capture | Description |
|---|---|
| `images/frida/1.png` | Lancement de `frida-server` sur l'emulateur Android |
| `images/frida/2.png` | Script minimal avec `Java.perform()` |
| `images/frida/3.png` | Injection de `hello.js` dans `jakhar.aseem.diva` |
| `images/frida/4.png` | Script Java pour masquer `Build.TAGS` et bypass RootBeer |
| `images/frida/5.png` | Tentative d'injection de `hello_native.js` avec erreur `TypeError` |
| `images/frida/6.png` | Script natif pour bloquer les chemins root suspects |

## Commandes utilisees

### Lancer frida-server

```bash
adb shell "/data/local/tmp/frida-server-17.10.0-android-x86 -l 0.0.0.0"
```

### Injecter un script au lancement de l'application

```bash
frida -U -f jakhar.aseem.diva -l "C:\Users\ORIGINAL\Desktop\hello.js"
```

### S'attacher a un processus deja lance

```bash
frida -U -n "Diva" -l "C:\Users\ORIGINAL\Desktop\hello_native.js"
```

## Erreur observee

L'erreur principale visible dans les captures est :

```text
TypeError: not a function
at <eval> (C:\Users\ORIGINAL\Desktop\hello_native.js:3)
```

Cette erreur peut venir de plusieurs causes :

- une API Frida mal appelee ;
- une fonction non disponible dans la version utilisee ;
- une variable qui ne contient pas une fonction ;
- une incompatibilite entre le script et le contexte d'injection ;
- une erreur de syntaxe ou de reference dans `hello_native.js`.

Pour corriger, il faut verifier la ligne 3 du script et s'assurer que les fonctions Frida utilisees existent bien dans Frida `17.10.0`.

## Conclusion

Ces captures montrent une progression complete autour de Frida :

1. lancement de `frida-server` sur Android ;
2. creation d'un script minimal avec `Java.perform()` ;
3. injection reussie dans l'application `jakhar.aseem.diva` ;
4. preparation d'un bypass Java contre `Build.TAGS` et RootBeer ;
5. tentative de bypass natif ;
6. analyse de l'erreur rencontree dans le script natif.

Le test confirme que Frida peut s'attacher a l'emulateur Android et injecter un script dans l'application DIVA. Le bypass Java semble bien prepare pour masquer certains indicateurs de root, tandis que le bypass natif necessite une correction du script avant d'etre pleinement fonctionnel.
