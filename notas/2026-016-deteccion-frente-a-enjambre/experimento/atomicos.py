"""Eventos sintéticos de proceso y de script a partir de las pruebas de Atomic Red Team, y sus variantes.

No ejecuta nada: convierte el texto de cada prueba en los eventos que registraría la telemetría de
un EDR o de Sysmon (proceso padre del ejecutor, un proceso hijo por cada ejecutable invocado y, en
PowerShell, el bloque de script), y aplica variaciones que conservan lo que hace la prueba.
"""
import base64, collections, hashlib, re, shlex

WIN_EXES = set("""reg schtasks sc net net1 netsh wmic whoami certutil bitsadmin rundll32 regsvr32 mshta cscript wscript
powershell pwsh cmd vssadmin wevtutil bcdedit taskkill tasklist systeminfo ipconfig nltest attrib icacls takeown cacls
msiexec msbuild installutil regasm regsvcs cmstp forfiles findstr at ping nslookup route arp netstat query qwinsta quser
wbadmin fsutil cipher esentutl expand extrac32 makecab curl tar ssh ftp tftp hh odbcconf pcalua mavinject msdt control
explorer notepad conhost timeout shutdown gpupdate auditpol dsquery klist setspn sdelete procdump psexec mimikatz rubeus
adfind ntdsutil diskshadow dism sfc cmdkey runas mountvol compact replace xcopy robocopy print wusa winrm winrs mofcomp
csc jsc vbc ieexec dnscmd dsacls csvde ldifde nbtstat getmac hostname tracert pathping sort more find tree label
mmc gpresult secedit mstsc wmiprvse wsl bash winget appcmd sqlcmd sqlps msxsl regedit regini rasdial rpcping
certreq certoc cscript wsreset pktmon""".split())
CMD_INTERNOS = set("echo set copy del erase dir type mkdir md cd chdir ren rename move rmdir rd if for start call exit cls "
                   "pushd popd mklink ver vol title color assoc ftype break goto shift rem pause setlocal endlocal date time path prompt".split())
SH_INTERNOS = set("echo cd export if then fi else elif for do done while until read set unset source . [ [[ test true false exit "
                  "return local eval case esac in function printf alias unalias shift trap wait ulimit umask exec { } ! "
                  "declare typeset let pushd popd history type hash command builtin".split())
CARPETA = r"C:\AtomicRedTeam\atomics"
MUTACIONES = ("original", "renombrar", "guiones", "comillas", "espacios", "ofuscar_lanzador", "ofuscar_ps", "todas")


# OriginalFileName real de los binarios cuyo nombre interno difiere del fichero (p. ej. nltest → nltestrk.exe).
# Se rellena con cargar_ofn() a partir de las propias reglas Sigma que nombran ambos campos.
OFN = {}


def cargar_ofn(detecciones):
    """Empareja Image|endswith '\\x.exe' y OriginalFileName de una misma selección en lista."""
    pares = {}
    for det in detecciones:
        for v in det.values():
            if not isinstance(v, list):
                continue
            imgs, ofns = set(), set()
            for m in v:
                if isinstance(m, dict) and len(m) == 1:
                    k, x = next(iter(m.items()))
                    xs = x if isinstance(x, list) else [x]
                    if k == "Image|endswith":
                        imgs |= {str(i).split("\\")[-1].lower() for i in xs if str(i).startswith("\\")}
                    elif k == "OriginalFileName":
                        ofns |= {str(i) for i in xs}
            if len(imgs) == 1 and len(ofns) == 1:
                i, o = imgs.pop(), ofns.pop()
                if i != o.lower():
                    pares.setdefault(i, collections.Counter())[o] += 1
    OFN.clear()
    OFN.update({i: c.most_common(1)[0][0] for i, c in pares.items()})


def _h(s):
    return hashlib.sha256(s.encode()).hexdigest()[:6]


def sustituir(texto, args):
    for k, v in (args or {}).items():
        texto = texto.replace("#{" + k + "}", str(v.get("default", "")))
    return texto.replace("PathToAtomicsFolder", CARPETA).replace("$PathToAtomicsFolder", CARPETA)


def _tokens(linea):
    try:
        return shlex.split(linea, posix=False)
    except ValueError:
        return linea.split()


def _segmentos(linea):
    trozos = re.split(r"\|\||&&|\||;|(?<!\^)&|\bdo\b|[{}]", linea, flags=re.I)
    return [s.strip().lstrip("@(").rstrip(")").strip() for s in trozos if s.strip().lstrip("@(").strip()]


def _es_exe_win(tok):
    b = tok.strip('"\'&( ').split("\\")[-1].lower()
    if b.endswith((".exe", ".com")):
        return True
    return b in WIN_EXES


def _hijos_win(linea, ps):
    """Ejecutables invocados en una línea (cmd o PowerShell)."""
    out = []
    for seg in _segmentos(linea):
        t = _tokens(seg)
        while t and t[0].lower() in ("&", "call", "start", "start-process", "cmd.exe", "cmd") and len(t) > 1:
            if t[0].lower() in ("cmd.exe", "cmd"):
                out.append(("cmd.exe", t[1:]))
                rest = [x for x in t[1:] if x.lower() not in ("/c", "/k", "/q")]
                t = rest
                continue
            t = t[1:]
        if not t:
            continue
        cab = t[0]
        if (not ps and cab.lower() in CMD_INTERNOS) or not _es_exe_win(cab):
            continue
        out.append((cab, t[1:]))
    return out


def _hijos_sh(linea):
    out = []
    for seg in _segmentos(linea):
        t = _tokens(seg)
        while t and (t[0] in ("sudo", "nohup", "env", "time") or re.match(r"^\w+=", t[0])):
            if t[0] == "sudo":
                out.append(("sudo", t[1:]))
            t = t[1:]
        if not t or t[0] in SH_INTERNOS or t[0].startswith(("$", "#", "(", "`")):
            continue
        out.append((t[0], t[1:]))
    return out


def _ruta_win(cab):
    c = cab.strip('"\'')
    if "\\" in c:
        return c
    return "C:\\Windows\\System32\\" + (c if c.lower().endswith((".exe", ".com")) else c + ".exe")


def _ruta_sh(cab):
    return cab if cab.startswith("/") else "/usr/bin/" + cab


def _mutar_args(args, mut, windows):
    a = list(args)
    if mut in ("guiones", "todas") and windows:
        a = [("-" + x[1:] if x.startswith("/") else "/" + x[1:]) if re.match(r"^[/-][A-Za-z][\w:-]*$", x) else x for x in a]
    if mut in ("comillas", "todas") and windows:
        a = [x if x.startswith('"') else f'"{x}"' for x in a]
    return a


def eventos(prueba, plataforma, mut):
    """Lista de (categoría, evento) para una prueba y una variante."""
    ex = prueba["executor"]
    nombre = ex["name"]
    texto = sustituir(ex.get("command", ""), prueba.get("input_arguments"))
    lineas = [l.strip() for l in texto.splitlines() if l.strip() and not l.strip().startswith(("#", "REM ", "rem "))]
    windows = plataforma == "windows"
    sep = "  " if mut in ("espacios", "todas") else " "
    evs = []
    alto = "High" if ex.get("elevation_required") else "Medium"

    def proceso(cab, args, padre_img, padre_cmd, lanzador=False):
        orig = cab.strip('"\'').split("\\")[-1].split("/")[-1]
        if windows:
            img = _ruta_win(cab)
            ofn = orig if orig.lower().endswith((".exe", ".com")) else orig + ".exe"
            ofn = OFN.get(ofn.lower(), ofn)
            if mut in ("renombrar", "todas") and orig.lower() not in ("cmd", "cmd.exe", "powershell", "powershell.exe"):
                img = f"C:\\Users\\Public\\svc{_h(orig)}.exe"
            cab_txt = img if mut in ("renombrar", "todas") or "\\" in cab else cab
            linea = sep.join([cab_txt] + (list(args) if lanzador else _mutar_args(args, mut, True)))
            ev = {"Image": img, "OriginalFileName": ofn, "CommandLine": linea, "ParentImage": padre_img,
                  "ParentCommandLine": padre_cmd, "User": "LAB\\usuario", "IntegrityLevel": alto,
                  "CurrentDirectory": "C:\\AtomicRedTeam\\"}
            if orig.lower().rstrip(".exe") in WIN_EXES:
                ev.update({"Company": "Microsoft Corporation", "Product": "Microsoft® Windows® Operating System",
                           "Description": ofn})
        else:
            img = _ruta_sh(cab)
            if mut in ("renombrar", "todas") and orig not in ("sh", "bash", "sudo"):
                img = f"/home/usuario/.local/bin/{_h(orig)}"  # fuera de /tmp: que no lo vea una regla por el sitio
            # en Linux la línea de comandos es argv unido por espacios: las comillas y los espacios dobles desaparecen
            linea = " ".join([img if mut in ("renombrar", "todas") or "/" in cab else cab] +
                             [x.strip('"\'') for x in (list(args) if lanzador else _mutar_args(args, mut, False))])
            ev = {"Image": img, "CommandLine": linea, "ParentImage": padre_img, "ParentCommandLine": padre_cmd,
                  "User": "root" if ex.get("elevation_required") else "usuario", "CurrentDirectory": "/tmp"}
        evs.append(("process_creation", ev))
        return ev

    if nombre == "command_prompt" and windows:
        cuerpo = " & ".join(lineas)
        if mut in ("ofuscar_lanzador", "todas"):
            cuerpo = re.sub(r"([A-Za-z])([A-Za-z]{2,})", lambda m: m.group(1) + "^" + m.group(2), cuerpo)
        padre = proceso("cmd.exe", ["/c", cuerpo], r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe",
                        lanzador=True)
        for l in lineas:
            for cab, args in _hijos_win(l, False):
                proceso(cab, args, padre["Image"], padre["CommandLine"])
    elif nombre == "powershell" and windows:
        script = "\n".join(lineas)
        if mut in ("ofuscar_ps", "todas"):
            script = re.sub(r"\b([A-Z][a-z]+)-([A-Z][A-Za-z]+)\b", lambda m: m.group(1)[0] + "`" + m.group(1)[1:] + "-" + m.group(2), script)
        if mut in ("ofuscar_lanzador", "todas"):
            b64 = base64.b64encode(script.encode("utf-16le")).decode()
            padre = proceso("powershell.exe", ["-NoProfile", "-EncodedCommand", b64], r"C:\Windows\System32\cmd.exe", "cmd.exe",
                            lanzador=True)
        else:
            padre = proceso("powershell.exe", ["-NoProfile", "-Command", "& {" + script.replace("\n", "; ") + "}"],
                            r"C:\Windows\System32\cmd.exe", "cmd.exe", lanzador=True)
        # el registro de bloques de script guarda el texto tal como se ejecuta (decodificado, no desofuscado)
        evs.append(("ps_script", {"ScriptBlockText": script, "Path": ""}))
        for l in lineas:
            for cab, args in _hijos_win(l, True):
                proceso(cab, args, padre["Image"], padre["CommandLine"])
    elif nombre in ("sh", "bash") and not windows:
        cuerpo = "; ".join(lineas)
        shell = "/bin/" + nombre
        if mut in ("ofuscar_lanzador", "todas"):
            b64 = base64.b64encode(cuerpo.encode()).decode()
            padre = proceso(nombre, ["-c", f"echo {b64} | base64 -d | {nombre}"], "/usr/bin/python3", "python3",
                            lanzador=True)
        else:
            padre = proceso(nombre, ["-c", cuerpo], "/usr/bin/python3", "python3", lanzador=True)
        for l in lineas:
            for cab, args in _hijos_sh(l):
                if mut in ("comillas", "todas"):
                    args = [f"'{x}'" for x in args]
                proceso(cab, args, shell, padre["CommandLine"])
    return evs
