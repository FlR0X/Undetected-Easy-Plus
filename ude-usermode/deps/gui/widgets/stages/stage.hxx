#pragma once

namespace render::widgets {
	enum class stage_t {
		dashboard
	};

	inline std::wstring g_display_name;

	inline std::wstring executable_directory( ) {
		wchar_t module_path[ MAX_PATH ]{ };
		const auto length = GetModuleFileNameW( nullptr, module_path, MAX_PATH );
		if ( !length || length == MAX_PATH )
			return { };

		std::wstring path( module_path, length );
		const auto separator = path.find_last_of( L"\\/" );
		if ( separator == std::wstring::npos )
			return { };

		path.resize( separator + 1 );
		return path;
	}

	inline std::wstring windows_username( ) {
		wchar_t buffer[ 256 ]{ };
		auto size = static_cast< DWORD >( std::size( buffer ) );
		if ( GetUserNameW( buffer, &size ) && buffer[ 0 ] )
			return buffer;

		size = static_cast< DWORD >( std::size( buffer ) );
		if ( GetEnvironmentVariableW( L"USERNAME", buffer, size ) && buffer[ 0 ] )
			return buffer;

		return L"user";
	}

	inline void initialize_display_name( ) {
		static bool initialized = false;
		if ( initialized )
			return;
		initialized = true;

		// Always use the signed-in Windows account name; never the legacy log line.
		g_display_name = windows_username( );

		const auto log_path = executable_directory( ) + L"ude-log.txt";

		WIN32_FILE_ATTRIBUTE_DATA attributes{ };
		const auto exists = GetFileAttributesExW(
			log_path.c_str( ), GetFileExInfoStandard, &attributes
		) != FALSE;
		const auto empty = !exists ||
			( attributes.nFileSizeHigh == 0 && attributes.nFileSizeLow == 0 );

		// Only seed a new or empty log so existing scan history is never truncated.
		if ( !empty )
			return;

		FILE* file = nullptr;
		if ( _wfopen_s( &file, log_path.c_str( ), L"at, ccs=UTF-8" ) == 0 && file ) {
			fputws( g_display_name.c_str( ), file );
			fclose( file );
		}
	}
}
