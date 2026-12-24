#include "sd-dlopen.h"

SD_ELF_NOTE_DLOPEN("foo", "Enables foo", SD_ELF_NOTE_DLOPEN_PRIORITY_REQUIRED, "libfoo.so.1", "libfoo.so.0");
SD_ELF_NOTE_DLOPEN("bar", "Enables <bar> & more", SD_ELF_NOTE_DLOPEN_PRIORITY_SUGGESTED, "libbar.so.2");
SD_ELF_NOTE_DLOPEN("bar", "Enables <bar> & more", SD_ELF_NOTE_DLOPEN_PRIORITY_RECOMMENDED, "libbaz.so.3");
