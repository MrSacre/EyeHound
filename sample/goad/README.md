# GOAD collections

These are SharpHound collections of a full [GOAD](https://github.com/Orange-Cyberdefense/GOAD) lab (Game Of Active
Directory, by Orange Cyberdefense). The lab has 5 Windows servers, 3 domains (`sevenkingdoms.local`, its child
`north.sevenkingdoms.local` and `essos.local`) in 2 forests linked by a forest trust, with ADCS and MSSQL. It is built
to be vulnerable and its attack paths are known, which makes it a good place to try EyeHound. The collections were
made on 2026-12-03 on a fresh deployment (GOAD commit 74af01e).

| File | Collected as | Covers |
|---|---|---|
| `goad-sevenkingdoms-v*.zip` | sevenkingdoms administrator (DA and EA of the forest root), `-c All --searchforest` | sevenkingdoms + north |
| `goad-north-v*.zip` | north DA (eddard.stark), netonly, `-c All --domain north.sevenkingdoms.local` | north, with castelblack's local groups and sessions |
| `goad-essos-v*.zip` | essos DA (daenerys.targaryen), netonly, `-c All --domain essos.local` | essos |

Each zip exists in two versions. `v2.13.0` was made with the SharpHound shipped with BloodHound CE 9.3.0, and
`v2.18.0` with the SharpHound shipped with the latest BloodHound CE (December 2026), which adds the `sites` and
`siteservers` files.

Load the three zips of the same version together. The north collection is needed because the Enterprise Admin of
the forest root is admin on the DCs of the child domain but not on its member servers, so it got an access denied on
castelblack. With the three zips, every computer has its local groups and sessions.

All the names in these files are the public names of the GOAD lab, and the passwords found in some descriptions are
the public passwords of the lab. Nothing comes from a real network.
