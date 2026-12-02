/*
 * QNX C++ runtime support.
 *
 * The BB10 toolchain links QNX's C++ startup files, but it does not link
 * GCC's crtbegin.o, which normally defines __dso_handle for static object
 * destructors.  Defining it here lets the executable register its global
 * destructors with __cxa_atexit.
 */

#if defined(__QNX__)

extern "C" {
void* __dso_handle = &__dso_handle;
}

#endif
