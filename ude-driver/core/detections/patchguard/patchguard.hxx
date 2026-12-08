#pragma once

// PatchGuard context check.
//
// PatchGuard stores its context pointer immediately before a fixed suffix of
// three bugcheck routine pointers inside ntoskrnl's .data section:
//
//     [ context pointer ][ KeBugCheckEx ][ KeBugCheck2 ][ KiBugCheckDebugBreak ]
//
// KeBugCheckEx is exported, so it can be resolved at runtime. The other two
// routines are not exported; they are validated by requiring both to point
// inside the ntoskrnl image. The qword before the suffix is the context
// pointer, which PatchGuard initializes when it starts. A zero pointer means
// the context was never initialized; a non-canonical pointer means it was
// corrupted. Finding no suffix at all is reported as "not evaluated" because
// some builds do not use this layout.

namespace patchguard_integrity {
	constexpr auto m_module_name = "ntoskrnl.exe";
	constexpr auto m_section_name = ".data";

	inline bool is_kernel_pointer( unsigned long long value ) {
		return value >= 0xffff800000000000ull;
	}

	inline bool is_image_pointer(
		unsigned long long value,
		unsigned long long image_base,
		unsigned long image_size
	) {
		return value >= image_base && value < image_base + image_size;
	}

	bool scan( ioctl::command_t* command, const system_modules_t* modules ) {
		if ( !command || !modules )
			return false;

		const auto* module = module::disk::find_module_by_file_name( modules, m_module_name );
		if ( !module || !module->m_image_base || !module->m_image_size )
			return false;

		auto nt_headers = memory::validate_pe_image(
			static_cast< const unsigned char* >( module->m_image_base ),
			module->m_image_size
		);
		if ( !nt_headers )
			return false;

		const IMAGE_SECTION_HEADER* data_section = nullptr;
		auto sections = IMAGE_FIRST_SECTION( const_cast< IMAGE_NT_HEADERS64* >( nt_headers ) );
		for ( auto index = 0u; index < nt_headers->FileHeader.NumberOfSections; index++ ) {
			char name[ 9 ]{ };
			memcpy( name, sections[ index ].Name, sizeof( sections[ index ].Name ) );
			if ( ascii_equal_insensitive( name, m_section_name ) ) {
				data_section = &sections[ index ];
				break;
			}
		}

		if ( !data_section || data_section->VirtualAddress >= module->m_image_size )
			return false;

		auto section_size = data_section->Misc.VirtualSize;
		if ( !section_size || section_size > module->m_image_size - data_section->VirtualAddress )
			section_size = module->m_image_size - data_section->VirtualAddress;

		UNICODE_STRING bugcheck_name = RTL_CONSTANT_STRING( L"KeBugCheckEx" );
		const auto ke_bugcheck_ex = reinterpret_cast< unsigned long long >(
			MmGetSystemRoutineAddress( &bugcheck_name )
		);
		if ( !ke_bugcheck_ex )
			return false;

		const auto image_base = reinterpret_cast< unsigned long long >( module->m_image_base );
		const auto* bytes = static_cast< const unsigned char* >( module->m_image_base ) +
			data_section->VirtualAddress;

		auto candidates = 0ul;
		auto initialized = 0ul;
		auto missing = 0ul;
		auto corrupt = 0ul;
		unsigned long long missing_slot = 0;
		unsigned long long corrupt_value = 0;

		// The suffix is pointer aligned, and the context pointer precedes it,
		// so skip offset zero.
		for ( auto offset = sizeof( unsigned long long );
			offset + sizeof( unsigned long long ) * 3 <= section_size;
			offset += sizeof( unsigned long long ) ) {
			auto slots = reinterpret_cast< const unsigned long long* >( bytes + offset );
			if ( slots[ 0 ] != ke_bugcheck_ex )
				continue;
			if ( !is_image_pointer( slots[ 1 ], image_base, module->m_image_size ) )
				continue;
			if ( !is_image_pointer( slots[ 2 ], image_base, module->m_image_size ) )
				continue;

			candidates++;
			const auto context = slots[ -1 ];
			if ( !context ) {
				missing++;
				if ( !missing_slot )
					missing_slot = reinterpret_cast< unsigned long long >( slots - 1 );
			}
			else if ( !is_kernel_pointer( context ) || ( context & 7 ) ) {
				corrupt++;
				if ( !corrupt_value )
					corrupt_value = context;
			}
			else {
				initialized++;
			}
		}

		command->m_modules_scanned = 1;
		command->m_sections_scanned = 1;
		command->m_signature_candidates = candidates;
		command->m_result = true;
		command->m_error = STATUS_SUCCESS;

		auto detections = 0ul;
		if ( !candidates ) {
			utility::print(
				"patchguard: signature not found (layout unsupported or already modified)\n"
			);
			return true;
		}

		// A single initialized context is enough; stray suffix-shaped data
		// elsewhere in .data must not turn into a false positive.
		if ( !initialized ) {
			if ( missing ) {
				ioctl::add_detection(
					command,
					"ntoskrnl.exe!PatchGuardContext",
					report::m_patchguard_context_missing_violation,
					"pattern scan",
					missing_slot,
					sizeof( void* ),
					STATUS_SUCCESS
				);
				detections++;
			}
			if ( corrupt ) {
				ioctl::add_detection(
					command,
					"ntoskrnl.exe!PatchGuardContext",
					report::m_patchguard_context_corrupt_violation,
					"pattern scan",
					corrupt_value,
					sizeof( void* ),
					STATUS_NOT_FOUND
				);
				detections++;
			}
		}

		command->m_signature_detections = detections;
		utility::print(
			"patchguard: candidates=%lu initialized=%lu missing=%lu corrupt=%lu detections=%lu\n",
			candidates,
			initialized,
			missing,
			corrupt,
			detections
		);
		return true;
	}
}
