#pragma once

namespace memory_scan::physical_ranges {
	constexpr auto m_max_ranges = 512ul;
	constexpr auto m_max_value_size = 1024ul * 1024ul;
	constexpr auto m_loader_reserved_key =
		L"\\Registry\\Machine\\HARDWARE\\RESOURCEMAP\\System Resources\\Loader Reserved";
	constexpr auto m_loader_reserved_value = L".Raw";

	static_assert(
		sizeof( CM_PARTIAL_RESOURCE_DESCRIPTOR ) == 20,
		"unexpected resource descriptor layout" );

	void append_range(
		physical_range_t* ranges,
		unsigned long* count,
		unsigned long long start,
		unsigned long long length ) {
		if ( !ranges || !count || !length || *count >= m_max_ranges )
			return;

		auto end = start + length;
		if ( end <= start )
			return;

		// Ranges entirely inside the apertures the scan already treats as
		// device space describe MMIO, not RAM. Leaving them out preserves the
		// existing behavior for those addresses.
		if ( is_low_mmio_physical_range( start, end ) )
			return;

		ranges[ *count ].m_start = start;
		ranges[ *count ].m_end = end;
		( *count )++;
	}

	void collect_resource_list(
		const unsigned char* data,
		unsigned long size,
		physical_range_t* ranges,
		unsigned long* count ) {
		if ( !data || !ranges || !count || size < sizeof( unsigned long ) )
			return;

		unsigned long list_count = 0;
		memcpy( &list_count, data, sizeof( list_count ) );

		auto offset = static_cast< unsigned long >( sizeof( list_count ) );
		for ( auto list_index = 0ul; list_index < list_count; list_index++ ) {
			if ( offset > size || size - offset < 16 )
				return;

			unsigned long descriptor_count = 0;
			memcpy( &descriptor_count, data + offset + 12, sizeof( descriptor_count ) );
			offset += 16;

			for ( auto descriptor_index = 0ul; descriptor_index < descriptor_count; descriptor_index++ ) {
				if ( offset > size || size - offset < sizeof( CM_PARTIAL_RESOURCE_DESCRIPTOR ) )
					return;

				CM_PARTIAL_RESOURCE_DESCRIPTOR descriptor{ };
				memcpy( &descriptor, data + offset, sizeof( descriptor ) );
				offset += sizeof( descriptor );

				unsigned long long start = 0;
				unsigned long long length = 0;
				if ( descriptor.Type == CmResourceTypeMemory ) {
					start = static_cast< unsigned long long >( descriptor.u.Memory.Start.QuadPart );
					length = descriptor.u.Memory.Length;
				}
				else if ( descriptor.Type == CmResourceTypeMemoryLarge ) {
					if ( descriptor.Flags & CM_RESOURCE_MEMORY_LARGE_40 ) {
						start = static_cast< unsigned long long >( descriptor.u.Memory40.Start.QuadPart );
						length = static_cast< unsigned long long >( descriptor.u.Memory40.Length40 ) << 8;
					}
					else if ( descriptor.Flags & CM_RESOURCE_MEMORY_LARGE_48 ) {
						start = static_cast< unsigned long long >( descriptor.u.Memory48.Start.QuadPart );
						length = static_cast< unsigned long long >( descriptor.u.Memory48.Length48 ) << 16;
					}
					else if ( descriptor.Flags & CM_RESOURCE_MEMORY_LARGE_64 ) {
						start = static_cast< unsigned long long >( descriptor.u.Memory64.Start.QuadPart );
						length = static_cast< unsigned long long >( descriptor.u.Memory64.Length64 ) << 32;
					}
				}

				append_range( ranges, count, start, length );
			}
		}
	}

	void sort_and_merge( physical_range_t* ranges, unsigned long* count ) {
		if ( !ranges || !count || *count < 2 )
			return;

		for ( auto index = 1ul; index < *count; index++ ) {
			auto value = ranges[ index ];
			auto position = index;
			while ( position > 0 && ranges[ position - 1 ].m_start > value.m_start ) {
				ranges[ position ] = ranges[ position - 1 ];
				position--;
			}
			ranges[ position ] = value;
		}

		unsigned long merged = 1;
		for ( auto index = 1ul; index < *count; index++ ) {
			if ( ranges[ index ].m_start <= ranges[ merged - 1 ].m_end ) {
				if ( ranges[ index ].m_end > ranges[ merged - 1 ].m_end )
					ranges[ merged - 1 ].m_end = ranges[ index ].m_end;
				continue;
			}

			ranges[ merged++ ] = ranges[ index ];
		}

		*count = merged;
	}

	physical_range_t* load_loader_reserved( unsigned long* range_count ) {
		if ( range_count )
			*range_count = 0;

		if ( !range_count || KeGetCurrentIrql( ) != PASSIVE_LEVEL )
			return nullptr;

		UNICODE_STRING key_path{ };
		RtlInitUnicodeString( &key_path, m_loader_reserved_key );

		OBJECT_ATTRIBUTES attributes{ };
		InitializeObjectAttributes(
			&attributes,
			&key_path,
			OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
			nullptr,
			nullptr );

		HANDLE key = nullptr;
		auto status = ZwOpenKey( &key, KEY_READ, &attributes );
		if ( status ) {
			utility::print(
				"memory integrity: firmware ranges source=loader_reserved unavailable status=0x%lx\n",
				status );
			return nullptr;
		}

		UNICODE_STRING value_name{ };
		RtlInitUnicodeString( &value_name, m_loader_reserved_value );

		unsigned long required_size = 0;
		status = ZwQueryValueKey(
			key,
			&value_name,
			KeyValuePartialInformation,
			nullptr,
			0,
			&required_size );

		if ( ( status != STATUS_BUFFER_TOO_SMALL && status != STATUS_BUFFER_OVERFLOW ) ||
			!required_size || required_size > m_max_value_size ) {
			ZwClose( key );
			utility::print(
				"memory integrity: firmware ranges source=loader_reserved unavailable status=0x%lx size=%lu\n",
				status,
				required_size );
			return nullptr;
		}

		auto value = memory::allocate_pool< KEY_VALUE_PARTIAL_INFORMATION* >( required_size, 1 );
		if ( !value ) {
			ZwClose( key );
			utility::print(
				"memory integrity: firmware ranges source=loader_reserved unavailable status=0x%lx\n",
				STATUS_INSUFFICIENT_RESOURCES );
			return nullptr;
		}

		memset( value, 0, required_size );
		status = ZwQueryValueKey(
			key,
			&value_name,
			KeyValuePartialInformation,
			value,
			required_size,
			&required_size );

		ZwClose( key );

		if ( status || value->Type != REG_RESOURCE_LIST ||
			value->DataLength < sizeof( unsigned long ) ) {
			utility::print(
				"memory integrity: firmware ranges source=loader_reserved unavailable status=0x%lx type=%lu size=%lu\n",
				status,
				value->Type,
				value->DataLength );
			memory::free_pool( value );
			return nullptr;
		}

		auto ranges = memory::allocate_pool< physical_range_t* >(
			sizeof( physical_range_t ) * m_max_ranges,
			1 );
		if ( !ranges ) {
			memory::free_pool( value );
			utility::print(
				"memory integrity: firmware ranges source=loader_reserved unavailable status=0x%lx\n",
				STATUS_INSUFFICIENT_RESOURCES );
			return nullptr;
		}

		memset( ranges, 0, sizeof( physical_range_t ) * m_max_ranges );

		unsigned long count = 0;
		collect_resource_list(
			reinterpret_cast< const unsigned char* >( value->Data ),
			value->DataLength,
			ranges,
			&count );
		memory::free_pool( value );

		if ( !count ) {
			memory::free_pool( ranges );
			utility::print(
				"memory integrity: firmware ranges source=loader_reserved count=0\n" );
			return nullptr;
		}

		sort_and_merge( ranges, &count );
		*range_count = count;

		utility::print(
			"memory integrity: firmware ranges source=loader_reserved count=%lu first=0x%llx last=0x%llx\n",
			count,
			ranges[ 0 ].m_start,
			ranges[ count - 1 ].m_end );

		return ranges;
	}
}
