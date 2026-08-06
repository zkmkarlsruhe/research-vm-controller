# Mac OS 9.2.2 install on VM rvmc-demo-6128a2

Driven entirely via direct QMP through virsh on vmctl-lab (192.168.233.204),
because the noVNC mouse is broken. See/Move/Click loop per task brief.

## Outcome (in order)
1. Quit the stuck "Zielvolume" (no-valid-volume) installer window (Cmd-Q).
2. Opened iMac Install CD -> Dienstprogramme -> Laufwerke konfigurieren (Drive Setup).
3. Selected the uninitialised ATA disk (`<Nicht initialisiert>`, Bus 0 ID 0 LUN 0)
   and ran Initialisieren with the default "1 Mac OS" scheme.
   -> "Die Initialisierung war erfolgreich." Disk became volume "Ohne Titel"
   (mounted on desktop). This is the valid HFS+ install target.
   (OS 9.2 Drive Setup default for a 2 GB ATA disk = Mac OS Extended / HFS+.)
4. Quit Drive Setup, launched "Mac OS Installation" (the Mac OS 9.2.2 installer).
   Fortfahren -> Zielvolume auto = "Ohne Titel" (2038 MB free, 263 MB needed,
   genug Platz) -> Auswählen -> Wichtige Informationen -> Fortfahren ->
   Lizenzvertrag -> Fortfahren -> Akzeptieren -> "Software installieren" -> Start.
5. Install ran (~3-4 min wall under TCG) and COMPLETED. Final dialog:
   "Installation beendet. Klicken Sie in 'Beenden' ... oder 'Fortfahren' um
   weitere Softwarebestandteile zu installieren." Buttons: Fortfahren / Beenden
   (Beenden = default). Desktop now shows the installed extras (E-Mail,
   QuickTime Player, Sherlock 2, Registrieren bei App., Browser) on "Ohne Titel".

## STOPPED HERE (per brief: do NOT reboot)
The VM is parked at the "Installation beendet" success dialog. It has NOT been
rebooted, NOT clicked Beenden/Fortfahren. This is the clean point to extract the
golden, or for marc to click the final Beenden + restart by hand.
Note: this build's completion path shows "Installation beendet" (Quit) rather
than an explicit "Neustart/Restart" button — clicking Beenden just quits the
installer back to the (still-CD-booted) Finder; the real boot-from-HD happens on
the next VM reboot.

## Driving gotchas learned (for next time)
- Clicks need a real hold: btn down -> sleep ~0.15s -> btn up. Tight/batched
  down+up double-clicks did NOT register reliably.
- Double-click: down/hold/up, ~0.18s gap, down/hold/up.
- Mouse has acceleration: pin to top-left (rel -4000,-4000) to get a known
  origin, then step + screendump to verify. Small moves ~1:1, big moves ~1.3-1.6x.
- The visible cursor can drift from the real input pointer. To verify a button
  click will land: btn-down, screendump while HELD — a real OS9 button inverts
  (darkens) when pressed-on. If it doesn't darken, the pointer isn't on it;
  re-pin to corner and re-approach.
- Modifier combos via `virsh send-key --codeset linux KEY_LEFTMETA KEY_X` work
  (verified Cmd-A select-all, Cmd-Q quit, Cmd-O open).
- Return triggers the DEFAULT button on main installer panes (Fortfahren/Auswählen
  /Start), but did NOT trigger Akzeptieren in the license sub-dialog -> had to
  click it directly.
- screendump: virsh qemu-monitor-command ... --hmp 'screendump /tmp/m9.ppm'
  then ffmpeg ppm->png (libvirt PNG screenshot broken on this fork). 640x480.

## Screenshots (macos9-install/screenshots/)
- 01 Drive Setup, ATA <Nicht initialisiert>
- 02 ATA disk selected, Initialisieren enabled
- 03 Initialisieren confirm dialog (1 Mac OS)
- 04 "Die Initialisierung war erfolgreich" + "Ohne Titel" on desktop
- 05 Installer Zielvolume auto-picked "Ohne Titel"
- 06 Install started (Apple Festplattentreiber aktualisieren)
- (completion screenshot added when install finishes)
