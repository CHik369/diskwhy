# Behavior Sources

The knowledge base favors vendor documentation for paths and lifecycle behavior.

- [Apple: Free up storage space on Mac](https://support.apple.com/en-us/102624) explains that System Data is a general category for files that do not fit a more specific category.
- [Apple: Optimize storage space](https://support.apple.com/guide/mac-help/optimize-storage-space-sysp4ee93ca4/mac) documents macOS-managed cache and log cleanup.
- [Docker: Uninstall Docker Desktop](https://docs.docker.com/desktop/uninstall/) lists macOS leftovers such as `~/Library/Group Containers/group.com.docker` and `~/.docker`, and warns that uninstalling destroys local containers, images, and volumes.
- [Docker Desktop for Mac FAQ](https://docs.docker.com/desktop/troubleshoot-and-support/faqs/macfaqs/) documents the large `Docker.raw` disk image and recommends Docker-aware inspection and pruning.
- [Parallels Desktop: Set where virtual machines are stored](https://docs.parallels.com/landing/pdfm-ug/parallels-desktop-for-mac-26-users-guide/advanced-topics/working-with-virtual-machines/about-virtual-machines/set-where-virtual-machines-are-stored) documents `~/Parallels` as the default VM directory.
- [DaisyDisk: Hidden space](https://daisydiskapp.com/manual/hidden-space) describes unaccounted storage caused by restricted folders, purgeable data, snapshots, and APFS volumes.
- [JetBrains: Directories used by PhpStorm](https://www.jetbrains.com/help/phpstorm/directories-used-by-the-ide-to-store-settings-caches-plugins-and-logs.html) separates configuration, plugins, caches, Local History, and logs; DiskWhy protects configuration and plugins.
- [JetBrains: Invalidate caches](https://www.jetbrains.com/help/phpstorm/invalidate-caches.html) documents the IDE-controlled cleanup and restart workflow, including the separate Local History option.

Rules without a public vendor path reference remain conservative: they are rated `PROTECTED` or `REVIEW`, never presented as automatically safe.
