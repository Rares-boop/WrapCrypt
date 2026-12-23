/**
 * @file export.h
 * @brief WCR_API: marks the functions exported by the wrapcrypt library.
 *
 * WCR_SHARED  define it when wrapcrypt is built or used as a Windows DLL
 *             (the CMake target defines it for you).
 * WCR_BUILD   defined only while the DLL itself is being compiled.
 *
 * With neither defined (static library), WCR_API expands to nothing on Windows.
 */

#ifndef WRAPCRYPT_EXPORT_H
#define WRAPCRYPT_EXPORT_H

#if defined(_WIN32)
#if defined(WCR_SHARED) && defined(WCR_BUILD)
#define WCR_API __declspec(dllexport)
#elif defined(WCR_SHARED)
#define WCR_API __declspec(dllimport)
#else
#define WCR_API
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define WCR_API __attribute__((visibility("default")))
#else
#define WCR_API
#endif

#endif /* WRAPCRYPT_EXPORT_H */
