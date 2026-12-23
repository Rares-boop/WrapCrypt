cmake_minimum_required(VERSION 3.16)

project(wrapcrypt VERSION 1.0.0 LANGUAGES C)

option(BUILD_SHARED_LIBS "Build wrapcrypt as a DLL / shared library" ON)
option(WCR_BUILD_TESTS "Build the test program" ON)

# On Windows, use the OpenSSL from third_party/openssl/{win32,x64} unless told otherwise.
if(WIN32 AND NOT DEFINED OPENSSL_ROOT_DIR)
	if(CMAKE_SIZEOF_VOID_P EQUAL 8)
		set(OPENSSL_ROOT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/openssl/x64")
	else()
		set(OPENSSL_ROOT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/openssl/win32")
	endif()
endif()

find_package(OpenSSL 1.1.1 REQUIRED COMPONENTS Crypto)

# ---- library ----
add_library(wrapcrypt
	src/common/common.c
	src/common/fsutil.c
	src/common/pemutil.c
	src/ec/ec.c
	src/ec/ecdh.c
	src/ec/ecdsa.c
	src/engine/engine.c
	src/engine/header.c
	src/engine/keys.c
	src/engine/modes.c
	src/hash/hash.c
	src/kdf/kdf.c
	src/legacy/aes.c
	src/legacy/des.c
	src/legacy/dsa.c
	src/masterkey/masterkey.c
	src/rsa/rsa.c
)
add_library(wrapcrypt::wrapcrypt ALIAS wrapcrypt)

target_include_directories(wrapcrypt
	PUBLIC
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
		$<INSTALL_INTERFACE:include>
	PRIVATE
		src
)
target_link_libraries(wrapcrypt PUBLIC OpenSSL::Crypto)

set_target_properties(wrapcrypt PROPERTIES
	VERSION ${PROJECT_VERSION}
	SOVERSION ${PROJECT_VERSION_MAJOR}
	C_STANDARD 11
	C_VISIBILITY_PRESET hidden
)

if(BUILD_SHARED_LIBS)
	target_compile_definitions(wrapcrypt PUBLIC WCR_SHARED PRIVATE WCR_BUILD)
endif()

# Warnings, for our own code only.
function(wcr_set_warnings target)
	if(MSVC)
		target_compile_options(${target} PRIVATE /W4 /sdl)
		target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
	else()
		target_compile_options(${target} PRIVATE -Wall -Wextra)
	endif()
	# wrapcrypt uses the 1.1.1 API on purpose; OpenSSL 3 marks parts of it deprecated.
	target_compile_definitions(${target} PRIVATE OPENSSL_SUPPRESS_DEPRECATED)
endfunction()
wcr_set_warnings(wrapcrypt)

# ---- tests ----
if(WCR_BUILD_TESTS)
	enable_testing()

	add_executable(wrapcrypt_test
		test/main.c
		test/test_aes.c
		test/test_common.c
		test/test_des.c
		test/test_dsa.c
		test/test_ec.c
		test/test_ecdh.c
		test/test_ecdsa.c
		test/test_engine.c
		test/test_hash.c
		test/test_kdf.c
		test/test_master_key.c
		test/test_rsa.c
		test/test_util.c
		test/test_vectors.c
	)
	# test_vectors.c calls the internal mode functions, which a DLL does not export.
	if(BUILD_SHARED_LIBS)
		target_sources(wrapcrypt_test PRIVATE src/engine/modes.c)
	endif()
	target_include_directories(wrapcrypt_test PRIVATE src)
	target_link_libraries(wrapcrypt_test PRIVATE wrapcrypt)
	set_target_properties(wrapcrypt_test PROPERTIES C_STANDARD 11)
	wcr_set_warnings(wrapcrypt_test)

	# Put the program and the DLLs it needs in one folder.
	if(WIN32)
		set_target_properties(wrapcrypt wrapcrypt_test PROPERTIES
			RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
		file(GLOB WCR_OPENSSL_DLL "${OPENSSL_INCLUDE_DIR}/../bin/libcrypto-*.dll")
		foreach(dll IN LISTS WCR_OPENSSL_DLL)
			add_custom_command(TARGET wrapcrypt_test POST_BUILD
				COMMAND ${CMAKE_COMMAND} -E copy_if_different "${dll}" "$<TARGET_FILE_DIR:wrapcrypt_test>")
		endforeach()
	endif()

	add_test(NAME wrapcrypt_test COMMAND wrapcrypt_test WORKING_DIRECTORY "${CMAKE_BINARY_DIR}")
endif()

# ---- install ----
include(GNUInstallDirs)
install(TARGETS wrapcrypt
	RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
	LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
	ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
)
install(DIRECTORY include/wrapcrypt DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
