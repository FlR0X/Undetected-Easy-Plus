#pragma once

// Undetected Easy+ hypervisor detection engine.
//
// Used by the Undetected Easy+ usermode scan category. The engine is deliberately
// independent of the Undetected Easy+ driver types: it only returns plain findings, which
// the caller can map into whatever report format it needs.
//
// Detection coverage:
//   - VMAware (vendored, 84 techniques) via its public API
//   - Hypervisor-Detection (CPUID/FYL2XP1 timing, invalid leaf, highest low leaf,
//     known vendor strings)
//   - EAC/BattlEye-style probes that are safe from ring 3: hypervisor bit,
//     vendor/interface leaves, CPUID exit latency, RDTSC intercept latency,
//     APIC topology, leaf 0x16 frequency sanity, unknown hypervisor leaves
//   - Ring-0-only probes (TSC_ADJUST, IA32_DEBUGCTL/LBR, VMCALL, INVD) are
//     reported as not evaluated instead of being guessed from user mode.

#include <Windows.h>
#include <intrin.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "vmaware.hpp"

namespace hypervisor {
	enum class check_status {
		passed,
		informational,
		detected
	};

	struct finding {
		std::string name;
		std::string subject;
		std::string detail;
		std::string method;
		check_status status = check_status::informational;
	};

	struct cpu_info {
		std::string vendor;
		std::string brand;
		std::uint32_t max_basic_leaf = 0;
		std::uint32_t max_extended_leaf = 0;
		std::uint32_t family = 0;
		std::uint32_t model = 0;
		std::uint32_t stepping = 0;
	};

	struct hypervisor_info {
		bool present_bit = false;
		std::uint32_t max_leaf = 0;
		std::string vendor;
		std::string interface_id;
		std::string brand;
	};

	struct timing_info {
		double cpuid_ns = 0.0;
		double fyl2xp1_ns = 0.0;
		double cpuid_cycles = 0.0;
		double rdtsc_cycles = 0.0;
		bool profile_detected = false;
	};

	struct topology_info {
		std::uint32_t os_logical = 0;
		std::uint32_t os_packages = 0;
		std::uint32_t smt_shift = 0;
		std::uint32_t smt_count = 0;
		std::uint32_t core_shift = 0;
		std::uint32_t core_count = 0;
		std::uint32_t initial_apic_id = 0;
		bool leaf_0b = false;
		bool leaf_1f = false;
	};

	struct report {
		cpu_info cpu;
		hypervisor_info hv;
		timing_info timing;
		topology_info topology;

		std::uint32_t nominal_mhz = 0;
		std::uint32_t cpuid_base_mhz = 0;
		std::uint32_t cpuid_max_mhz = 0;
		std::uint32_t cpuid_bus_mhz = 0;

		bool vmaware_detected = false;
		unsigned vmaware_percentage = 0;
		unsigned vmaware_detected_count = 0;
		unsigned vmaware_technique_count = 0;
		std::string vmaware_brand;
		std::string vmaware_type;
		std::string vmaware_conclusion;
		std::vector< std::string > vmaware_flags;

		std::vector< finding > findings;
		unsigned detected = 0;
		unsigned passed = 0;
		unsigned informational = 0;
		std::string timestamp;
	};

	namespace detail {
		struct cpuid_regs {
			std::uint32_t eax = 0;
			std::uint32_t ebx = 0;
			std::uint32_t ecx = 0;
			std::uint32_t edx = 0;
		};

		inline cpuid_regs cpuid( std::uint32_t leaf, std::uint32_t subleaf = 0 ) {
			int values[ 4 ]{ };
			__cpuidex( values, static_cast< int >( leaf ), static_cast< int >( subleaf ) );
			cpuid_regs result;
			result.eax = static_cast< std::uint32_t >( values[ 0 ] );
			result.ebx = static_cast< std::uint32_t >( values[ 1 ] );
			result.ecx = static_cast< std::uint32_t >( values[ 2 ] );
			result.edx = static_cast< std::uint32_t >( values[ 3 ] );
			return result;
		}

		inline bool same_regs( const cpuid_regs& left, const cpuid_regs& right ) {
			return left.eax == right.eax && left.ebx == right.ebx &&
				left.ecx == right.ecx && left.edx == right.edx;
		}

		inline std::string bytes_to_string(
			std::uint32_t first,
			std::uint32_t second,
			std::uint32_t third
		) {
			char buffer[ 13 ]{ };
			std::memcpy( buffer + 0, &first, 4 );
			std::memcpy( buffer + 4, &second, 4 );
			std::memcpy( buffer + 8, &third, 4 );
			buffer[ 12 ] = '\0';
			return std::string( buffer );
		}

		inline std::string trim_vendor( std::string value ) {
			while ( !value.empty( ) && ( value.back( ) == '\0' || value.back( ) == ' ' ) )
				value.pop_back( );
			return value;
		}

		inline std::string hex_regs( const cpuid_regs& regs ) {
			char buffer[ 64 ]{ };
			std::snprintf(
				buffer, sizeof( buffer ),
				"eax=0x%08x ebx=0x%08x ecx=0x%08x edx=0x%08x",
				regs.eax, regs.ebx, regs.ecx, regs.edx
			);
			return std::string( buffer );
		}

		inline std::string hex32( std::uint32_t value ) {
			char buffer[ 16 ]{ };
			std::snprintf( buffer, sizeof( buffer ), "0x%x", value );
			return std::string( buffer );
		}

		inline bool starts_with( const std::string& value, const char* prefix ) {
			if ( !prefix )
				return false;
			const auto length = std::strlen( prefix );
			return value.size( ) >= length && value.compare( 0, length, prefix ) == 0;
		}

		inline bool is_known_hypervisor_vendor( const std::string& vendor ) {
			static const char* known[ ] = {
				"KVMKVMKVM",
				"Microsoft Hv",
				"VMwareVMware",
				"XenVMMXenVMM",
				"prl hyperv",
				"VBoxVBoxVBox",
				"bhyve bhyve",
				"Bhyve Bhyve",
				"ACRNACRNACRN",
				"QNXQVMBSQG",
				"LinuxKVMHv",
				"Jailhouse",
				"TCGTCGTCGTCG",
				"Hv#1"
			};

			for ( const auto candidate : known ) {
				if ( starts_with( vendor, candidate ) )
					return true;
			}
			return false;
		}

		inline bool is_printable( const std::string& value ) {
			for ( const auto character : value ) {
				if ( character && ( character < 0x20 || character > 0x7e ) )
					return false;
			}
			return true;
		}

		// FYL2XP1 is used as the arithmetic baseline because it is a single
		// x87 instruction with a stable latency and is not intercepted by
		// hypervisors. The stub keeps the x87 stack balanced:
		//   fld1; fld1; fyl2xp1; fstp st(0); ret
		// A dedicated read/execute section avoids MASM, an RWX allocation, and
		// the linker's .text data-segment restriction.
#if defined( _M_X64 ) || defined( _M_IX86 )
#pragma section( ".hvx87", execute, read )
		__declspec( allocate( ".hvx87" ) ) inline const unsigned char g_fyl2xp1_stub[ ] = {
			0xd9, 0xe8,		// fld1
			0xd9, 0xe8,		// fld1
			0xd9, 0xf9,		// fyl2xp1
			0xdd, 0xd8,		// fstp st(0)
			0xc3			// ret
		};

		using fyl2xp1_fn = void( * )( );

		inline void execute_fyl2xp1( ) {
			auto function = reinterpret_cast< fyl2xp1_fn >(
				const_cast< unsigned char* >( g_fyl2xp1_stub )
			);
			function( );
		}
#endif

		inline double ticks_to_nanoseconds( long long delta, long long frequency ) {
			if ( frequency <= 0 )
				return 0.0;
			return static_cast< double >( delta ) * 1000000000.0 /
				static_cast< double >( frequency );
		}

		inline void measure_timing_pair( double* cpuid_ns, double* fyl2xp1_ns ) {
			if ( !cpuid_ns || !fyl2xp1_ns )
				return;

			constexpr auto samples = 5;
			LARGE_INTEGER frequency{ };
			QueryPerformanceFrequency( &frequency );

			long long cpuid_total = 0;
			long long fyl2xp1_total = 0;
			LARGE_INTEGER start{ };
			LARGE_INTEGER end{ };

			for ( auto index = 0; index < samples; index++ ) {
				QueryPerformanceCounter( &start );
				volatile auto value = cpuid( 1 );
				( void )value;
				QueryPerformanceCounter( &end );
				cpuid_total += end.QuadPart - start.QuadPart;
			}

			for ( auto index = 0; index < samples; index++ ) {
				QueryPerformanceCounter( &start );
				execute_fyl2xp1( );
				QueryPerformanceCounter( &end );
				fyl2xp1_total += end.QuadPart - start.QuadPart;
			}

			*cpuid_ns = ticks_to_nanoseconds( cpuid_total, frequency.QuadPart ) /
				static_cast< double >( samples );
			*fyl2xp1_ns = ticks_to_nanoseconds( fyl2xp1_total, frequency.QuadPart ) /
				static_cast< double >( samples );
		}

		inline bool profile_cpuid_against_fyl2xp1(
			double* average_cpuid_ns,
			double* average_fyl2xp1_ns
		) {
			constexpr auto rounds = 5;
			auto positives = 0;
			auto negatives = 0;
			auto cpuid_sum = 0.0;
			auto fyl2xp1_sum = 0.0;

			for ( auto round = 0; round < rounds; round++ ) {
				auto cpuid_ns = 0.0;
				auto fyl2xp1_ns = 0.0;
				measure_timing_pair( &cpuid_ns, &fyl2xp1_ns );
				cpuid_sum += cpuid_ns;
				fyl2xp1_sum += fyl2xp1_ns;

				if ( fyl2xp1_ns <= cpuid_ns )
					positives++;
				else
					negatives++;
			}

			if ( average_cpuid_ns )
				*average_cpuid_ns = cpuid_sum / static_cast< double >( rounds );
			if ( average_fyl2xp1_ns )
				*average_fyl2xp1_ns = fyl2xp1_sum / static_cast< double >( rounds );

			return positives >= negatives;
		}

		inline double measure_cpuid_cycles( ) {
			auto best = ~0ull;
			unsigned int auxiliary = 0;
			for ( auto index = 0; index < 32; index++ ) {
				const auto start = __rdtscp( &auxiliary );
				volatile auto value = cpuid( 0 );
				( void )value;
				const auto end = __rdtscp( &auxiliary );
				best = ( std::min )( best, end - start );
			}
			return static_cast< double >( best );
		}

		inline double measure_rdtsc_cycles( ) {
			auto best = ~0ull;
			unsigned int auxiliary = 0;
			for ( auto index = 0; index < 64; index++ ) {
				const auto start = __rdtscp( &auxiliary );
				const auto end = __rdtscp( &auxiliary );
				best = ( std::min )( best, end - start );
			}
			return static_cast< double >( best );
		}

		inline std::uint32_t read_nominal_mhz( ) {
			DWORD value = 0;
			DWORD size = sizeof( value );
			const auto status = RegGetValueW(
				HKEY_LOCAL_MACHINE,
				L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
				L"~MHz",
				RRF_RT_REG_DWORD,
				nullptr,
				&value,
				&size
			);
			return status == ERROR_SUCCESS ? static_cast< std::uint32_t >( value ) : 0;
		}

		inline std::uint32_t count_processor_packages( ) {
			DWORD length = 0;
			GetLogicalProcessorInformationEx( RelationProcessorPackage, nullptr, &length );
			if ( !length )
				return 1;

			std::vector< unsigned char > buffer( length );
			if ( !GetLogicalProcessorInformationEx(
				RelationProcessorPackage,
				reinterpret_cast< PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX >( buffer.data( ) ),
				&length
			) )
				return 1;

			auto count = 0u;
			auto offset = 0u;
			while ( offset < length ) {
				const auto entry = reinterpret_cast< PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX >(
					buffer.data( ) + offset
				);
				if ( entry->Relationship == RelationProcessorPackage )
					count++;
				if ( entry->Size == 0 )
					break;
				offset += entry->Size;
			}
			return count ? count : 1;
		}

		inline std::string current_timestamp( ) {
			SYSTEMTIME time{ };
			GetSystemTime( &time );
			char buffer[ 64 ]{ };
			std::snprintf(
				buffer, sizeof( buffer ),
				"%04u-%02u-%02uT%02u:%02u:%02uZ",
				time.wYear, time.wMonth, time.wDay,
				time.wHour, time.wMinute, time.wSecond
			);
			return std::string( buffer );
		}

		inline std::string json_escape( const std::string& value ) {
			std::string result;
			result.reserve( value.size( ) + 8 );
			for ( const auto character : value ) {
				switch ( character ) {
				case '\\': result += "\\\\"; break;
				case '"': result += "\\\""; break;
				case '\b': result += "\\b"; break;
				case '\f': result += "\\f"; break;
				case '\n': result += "\\n"; break;
				case '\r': result += "\\r"; break;
				case '\t': result += "\\t"; break;
				default:
					if ( static_cast< unsigned char >( character ) < 0x20 ) {
						char escape[ 8 ]{ };
						std::snprintf(
							escape, sizeof( escape ), "\\u%04x",
							static_cast< unsigned int >(
								static_cast< unsigned char >( character )
							)
						);
						result += escape;
					}
					else {
						result += character;
					}
					break;
				}
			}
			return result;
		}

		inline const char* status_name( check_status status ) {
			switch ( status ) {
			case check_status::passed: return "passed";
			case check_status::detected: return "detected";
			default: return "informational";
			}
		}

		inline void add_finding(
			report& output,
			const char* name,
			const char* subject,
			const std::string& detail,
			const char* method,
			check_status status
		) {
			finding entry;
			entry.name = name ? name : "";
			entry.subject = subject ? subject : "";
			entry.detail = detail;
			entry.method = method ? method : "";
			entry.status = status;
			output.findings.push_back( std::move( entry ) );

			if ( status == check_status::detected )
				output.detected++;
			else if ( status == check_status::passed )
				output.passed++;
			else
				output.informational++;
		}
	}

	inline report run( ) {
		report output;
		output.timestamp = detail::current_timestamp( );

		const auto leaf0 = detail::cpuid( 0, 0 );
		output.cpu.max_basic_leaf = leaf0.eax;
		output.cpu.vendor = detail::trim_vendor(
			detail::bytes_to_string( leaf0.ebx, leaf0.edx, leaf0.ecx )
		);

		const auto leaf1 = detail::cpuid( 1, 0 );
		output.cpu.family = ( leaf1.eax >> 8 ) & 0xf;
		output.cpu.model = ( leaf1.eax >> 4 ) & 0xf;
		output.cpu.stepping = leaf1.eax & 0xf;
		if ( output.cpu.family == 0xf ) {
			output.cpu.family += ( leaf1.eax >> 20 ) & 0xff;
			output.cpu.model += ( ( leaf1.eax >> 16 ) & 0xf ) << 4;
		}
		output.hv.present_bit = ( leaf1.ecx & ( 1u << 31 ) ) != 0;
		output.topology.initial_apic_id = ( leaf1.ebx >> 16 ) & 0xff;

		const auto leaf80000000 = detail::cpuid( 0x80000000, 0 );
		output.cpu.max_extended_leaf = leaf80000000.eax;
		if ( output.cpu.max_extended_leaf >= 0x80000004 ) {
			std::string brand;
			for ( auto leaf = 0x80000002u; leaf <= 0x80000004; leaf++ ) {
				const auto value = detail::cpuid( leaf, 0 );
				char block[ 16 ]{ };
				std::memcpy( block + 0, &value.eax, 4 );
				std::memcpy( block + 4, &value.ebx, 4 );
				std::memcpy( block + 8, &value.ecx, 4 );
				std::memcpy( block + 12, &value.edx, 4 );
				brand.append( block, 16 );
			}
			while ( !brand.empty( ) && ( brand.front( ) == ' ' || brand.front( ) == '\0' ) )
				brand.erase( brand.begin( ) );
			while ( !brand.empty( ) && ( brand.back( ) == ' ' || brand.back( ) == '\0' ) )
				brand.pop_back( );
			output.cpu.brand = brand;
		}

		if ( output.hv.present_bit ) {
			const auto vendor_leaf = detail::cpuid( 0x40000000, 0 );
			output.hv.max_leaf = vendor_leaf.eax;
			output.hv.vendor = detail::trim_vendor(
				detail::bytes_to_string( vendor_leaf.ebx, vendor_leaf.ecx, vendor_leaf.edx )
			);
			if ( output.hv.max_leaf >= 0x40000001 ) {
				const auto interface_leaf = detail::cpuid( 0x40000001, 0 );
				const auto interface_id = detail::bytes_to_string(
					interface_leaf.eax, interface_leaf.ebx, interface_leaf.ecx
				);
				output.hv.interface_id = detail::trim_vendor( interface_id );
			}
			if ( output.hv.max_leaf >= 0x40000004 ) {
				std::string brand;
				for ( auto leaf = 0x40000002u; leaf <= 0x40000004; leaf++ ) {
					const auto value = detail::cpuid( leaf, 0 );
					char block[ 16 ]{ };
					std::memcpy( block + 0, &value.eax, 4 );
					std::memcpy( block + 4, &value.ebx, 4 );
					std::memcpy( block + 8, &value.ecx, 4 );
					std::memcpy( block + 12, &value.edx, 4 );
					brand.append( block, 16 );
				}
				while ( !brand.empty( ) && ( brand.back( ) == '\0' || brand.back( ) == ' ' ) )
					brand.pop_back( );
				output.hv.brand = brand;
			}
		}
		else {
			// Some hypervisors leak leaf 0x40000000 without setting the
			// architectural present bit. Capture the leaf anyway.
			const auto vendor_leaf = detail::cpuid( 0x40000000, 0 );
			output.hv.max_leaf = vendor_leaf.eax;
			output.hv.vendor = detail::trim_vendor(
				detail::bytes_to_string( vendor_leaf.ebx, vendor_leaf.ecx, vendor_leaf.edx )
			);
		}

		// Highest basic leaf sanity.
		if ( output.cpu.max_basic_leaf == 0 || output.cpu.max_basic_leaf > 0x100 ||
			output.cpu.max_basic_leaf >= 0x40000000 ) {
			detail::add_finding(
				output,
				"invalid highest basic leaf",
				"CPUID leaf 0 EAX",
				"highest basic leaf is " +
					detail::hex32( output.cpu.max_basic_leaf ),
				"cpuid",
				check_status::detected
			);
		}
		else {
			detail::add_finding(
				output,
				"highest basic leaf",
				"CPUID leaf 0 EAX",
				"highest basic leaf is " +
					detail::hex32( output.cpu.max_basic_leaf ),
				"cpuid",
				check_status::passed
			);
		}

		// Architectural hypervisor present bit.
		if ( output.hv.present_bit ) {
			detail::add_finding(
				output,
				"hypervisor present bit",
				"CPUID leaf 1 ECX[31]",
				"the architectural hypervisor-present bit is set",
				"cpuid",
				check_status::detected
			);
		}
		else {
			detail::add_finding(
				output,
				"hypervisor present bit",
				"CPUID leaf 1 ECX[31]",
				"the architectural hypervisor-present bit is clear",
				"cpuid",
				check_status::passed
			);
		}

		// Vendor leaf.
		if ( !output.hv.vendor.empty( ) ) {
			const auto known = detail::is_known_hypervisor_vendor( output.hv.vendor );
			if ( !output.hv.present_bit ) {
				detail::add_finding(
					output,
					"hidden hypervisor vendor leaf",
					"CPUID leaf 0x40000000",
					"leaf 0x40000000 returned \"" + output.hv.vendor +
						"\" while the present bit is clear",
					"cpuid",
					check_status::detected
				);
			}
			else if ( known ) {
				detail::add_finding(
					output,
					"known hypervisor vendor",
					"CPUID leaf 0x40000000",
					"leaf 0x40000000 identifies \"" + output.hv.vendor +
						"\" (max leaf " + detail::hex32( output.hv.max_leaf ) + ")",
					"cpuid",
					check_status::detected
				);
			}
			else {
				detail::add_finding(
					output,
					"unknown hypervisor vendor",
					"CPUID leaf 0x40000000",
					"leaf 0x40000000 returned an unrecognised vendor \"" +
						output.hv.vendor + "\"",
					"cpuid",
					check_status::detected
				);
			}
		}
		else if ( output.hv.present_bit ) {
			detail::add_finding(
				output,
				"missing hypervisor vendor",
				"CPUID leaf 0x40000000",
				"the present bit is set but leaf 0x40000000 is empty",
				"cpuid",
				check_status::detected
			);
		}
		else {
			detail::add_finding(
				output,
				"hypervisor vendor leaf",
				"CPUID leaf 0x40000000",
				"leaf 0x40000000 does not advertise a hypervisor",
				"cpuid",
				check_status::passed
			);
		}

		// Hypervisor interface signature, informational only.
		if ( output.hv.present_bit ) {
			const auto printable = output.hv.interface_id.empty( ) ||
				detail::is_printable( output.hv.interface_id );
			detail::add_finding(
				output,
				"hypervisor interface signature",
				"CPUID leaf 0x40000001",
				printable && !output.hv.interface_id.empty( )
					? "interface signature \"" + output.hv.interface_id + "\""
					: "interface signature is empty or non-printable",
				"cpuid",
				check_status::informational
			);
		}

		// Invalid-leaf probe. Bare metal normally returns the same response
		// for an unsupported leaf and leaf 0x40000000.
		const auto invalid_leaf = detail::cpuid( 0x04201337, 0 );
		const auto vendor_leaf = detail::cpuid( 0x40000000, 0 );
		if ( !detail::same_regs( invalid_leaf, vendor_leaf ) ) {
			detail::add_finding(
				output,
				"invalid cpuid leaf",
				"CPUID leaf 0x04201337",
				"invalid leaf " + detail::hex_regs( invalid_leaf ) +
					" differs from leaf 0x40000000 " + detail::hex_regs( vendor_leaf ),
				"cpuid",
				check_status::detected
			);
		}
		else {
			detail::add_finding(
				output,
				"invalid cpuid leaf",
				"CPUID leaf 0x04201337",
				"invalid leaf matches leaf 0x40000000",
				"cpuid",
				check_status::passed
			);
		}

		// Highest-low-function probe from Hypervisor-Detection: leaf 1's EAX
		// (family/model/stepping) is used as an intentionally unsupported
		// leaf and compared against leaf 0x40000000.
		const auto family_leaf = detail::cpuid( leaf1.eax, 0 );
		if ( !detail::same_regs( family_leaf, vendor_leaf ) ) {
			detail::add_finding(
				output,
				"highest low function leaf",
				"CPUID leaf 1 EAX",
				"unsupported leaf " + detail::hex32( leaf1.eax ) +
					" differs from leaf 0x40000000",
				"cpuid",
				check_status::detected
			);
		}
		else {
			detail::add_finding(
				output,
				"highest low function leaf",
				"CPUID leaf 1 EAX",
				"unsupported leaf " + detail::hex32( leaf1.eax ) +
					" matches leaf 0x40000000",
				"cpuid",
				check_status::passed
			);
		}

		// CPUID-vs-FYL2XP1 timing profile. The raw round-by-round profile is
		// noisy on modern CPUs because each QPC pair is only tens of
		// nanoseconds, so a positive profile is treated as a detection only
		// when the independent CPUID exit-latency measurement agrees.
		output.timing.profile_detected = detail::profile_cpuid_against_fyl2xp1(
			&output.timing.cpuid_ns,
			&output.timing.fyl2xp1_ns
		);
		{
			// CPUID exit latency. A hypervisor that does not shadow CPUID pays a
			// VM-exit for every CPUID, which is an order of magnitude above the
			// bare-metal cost.
			output.timing.cpuid_cycles = detail::measure_cpuid_cycles( );
			output.timing.rdtsc_cycles = detail::measure_rdtsc_cycles( );

			const auto corroborated = output.timing.profile_detected &&
				output.timing.cpuid_cycles > 500.0 &&
				output.timing.cpuid_ns > output.timing.fyl2xp1_ns * 2.0;
			char buffer[ 224 ]{ };
			std::snprintf(
				buffer, sizeof( buffer ),
				"average CPUID %.1f ns vs FYL2XP1 %.1f ns, CPUID %0.f cycles (%s)",
				output.timing.cpuid_ns,
				output.timing.fyl2xp1_ns,
				output.timing.cpuid_cycles,
				corroborated
					? "profile corroborated by exit latency"
					: ( output.timing.profile_detected
						? "profile noise, not corroborated by exit latency"
						: "fyl2xp1 is slower than cpuid" )
			);
			detail::add_finding(
				output,
				"cpuid timing against fyl2xp1",
				"CPUID leaf 1 vs FYL2XP1",
				buffer,
				"qpc timing + rdtscp",
				corroborated
					? check_status::detected
					: ( output.timing.profile_detected
						? check_status::informational
						: check_status::passed )
			);
		}

		// CPUID exit latency. A hypervisor that does not shadow CPUID pays a
		// VM-exit for every CPUID, which is an order of magnitude above the
		// bare-metal cost.
		{
			const auto ratio = output.timing.rdtsc_cycles > 0.0
				? output.timing.cpuid_cycles / output.timing.rdtsc_cycles
				: 0.0;
			const auto suspicious = output.timing.cpuid_cycles > 800.0 && ratio > 8.0;
			char buffer[ 192 ]{ };
			std::snprintf(
				buffer, sizeof( buffer ),
				"min CPUID leaf 0 %.1f cycles, min RDTSCP pair %.1f cycles, ratio %.2f",
				output.timing.cpuid_cycles,
				output.timing.rdtsc_cycles,
				ratio
			);
			detail::add_finding(
				output,
				"cpuid exit latency",
				"CPUID leaf 0 serialized",
				buffer,
				"rdtscp timing",
				suspicious ? check_status::detected : check_status::passed
			);
		}

		// RDTSC intercept latency. Back-to-back RDTSCP should stay in the
		// tens of cycles; a trapped RDTSC is hundreds to thousands.
		{
			const auto suspicious = output.timing.rdtsc_cycles > 400.0;
			char buffer[ 160 ]{ };
			std::snprintf(
				buffer, sizeof( buffer ),
				"min back-to-back RDTSCP delta %.1f cycles",
				output.timing.rdtsc_cycles
			);
			detail::add_finding(
				output,
				"rdtsc intercept latency",
				"RDTSCP back-to-back",
				buffer,
				"rdtscp timing",
				suspicious ? check_status::detected : check_status::passed
			);
		}

		// APIC topology.
		output.topology.os_logical = GetActiveProcessorCount( ALL_PROCESSOR_GROUPS );
		output.topology.os_packages = detail::count_processor_packages( );

		auto read_topology_leaf = [ & ]( std::uint32_t leaf ) -> bool {
			const auto root = detail::cpuid( leaf, 0 );
			const auto root_type = ( root.ecx >> 8 ) & 0xff;
			if ( root_type == 0 )
				return false;

			for ( std::uint32_t subleaf = 0; subleaf < 32; subleaf++ ) {
				const auto value = detail::cpuid( leaf, subleaf );
				const auto type = ( value.ecx >> 8 ) & 0xff;
				if ( type == 0 )
					break;
				const auto shift = value.eax & 0x1f;
				const auto count = value.ebx & 0xffff;
				if ( type == 1 ) {
					output.topology.smt_shift = shift;
					output.topology.smt_count = count;
				}
				else if ( type == 2 ) {
					output.topology.core_shift = shift;
					output.topology.core_count = count;
				}
			}
			return true;
		};

		if ( output.cpu.max_basic_leaf >= 0x1f )
			output.topology.leaf_1f = read_topology_leaf( 0x1f );
		if ( !output.topology.leaf_1f && output.cpu.max_basic_leaf >= 0x0b )
			output.topology.leaf_0b = read_topology_leaf( 0x0b );

		if ( output.topology.leaf_0b || output.topology.leaf_1f ) {
			auto mismatch = false;
			if ( output.topology.os_packages <= 1 && output.topology.core_count != 0 )
				mismatch = output.topology.core_count != output.topology.os_logical;

			char buffer[ 256 ]{ };
			std::snprintf(
				buffer, sizeof( buffer ),
				"OS %u logical / %u package(s), CPUID SMT %u@%u, core %u@%u (leaf 0x%x)",
				output.topology.os_logical,
				output.topology.os_packages,
				output.topology.smt_count,
				output.topology.smt_shift,
				output.topology.core_count,
				output.topology.core_shift,
				output.topology.leaf_1f ? 0x1f : 0x0b
			);
			detail::add_finding(
				output,
				"apic topology mismatch",
				"CPUID leaf 0xB/0x1F",
				buffer,
				"cpuid + OS topology",
				mismatch ? check_status::detected : check_status::passed
			);
		}
		else {
			detail::add_finding(
				output,
				"apic topology",
				"CPUID leaf 0xB/0x1F",
				"topology leaf is not supported by this CPU",
				"cpuid",
				check_status::informational
			);
		}

		// Leaf 0x16 frequency sanity.
		output.nominal_mhz = detail::read_nominal_mhz( );
		if ( output.cpu.max_basic_leaf >= 0x16 ) {
			const auto frequency = detail::cpuid( 0x16, 0 );
			output.cpuid_base_mhz = frequency.eax & 0xffff;
			output.cpuid_max_mhz = frequency.ebx & 0xffff;
			output.cpuid_bus_mhz = frequency.ecx & 0xffff;

			auto suspicious = false;
			if ( output.cpuid_base_mhz == 0 || output.cpuid_max_mhz == 0 )
				suspicious = true;
			else if ( output.cpuid_base_mhz > output.cpuid_max_mhz )
				suspicious = true;
			else if ( output.nominal_mhz ) {
				const auto difference = output.cpuid_base_mhz > output.nominal_mhz
					? output.cpuid_base_mhz - output.nominal_mhz
					: output.nominal_mhz - output.cpuid_base_mhz;
				if ( difference * 4 > output.nominal_mhz )
					suspicious = true;
			}

			char buffer[ 192 ]{ };
			std::snprintf(
				buffer, sizeof( buffer ),
				"leaf 0x16 base %u MHz / max %u MHz / bus %u MHz, registry nominal %u MHz",
				output.cpuid_base_mhz,
				output.cpuid_max_mhz,
				output.cpuid_bus_mhz,
				output.nominal_mhz
			);
			detail::add_finding(
				output,
				"processor frequency mismatch",
				"CPUID leaf 0x16",
				buffer,
				"cpuid + registry",
				suspicious ? check_status::detected : check_status::passed
			);
		}
		else {
			detail::add_finding(
				output,
				"processor frequency leaf",
				"CPUID leaf 0x16",
				"leaf 0x16 is not supported; nominal registry value is " +
					std::to_string( output.nominal_mhz ) + " MHz",
				"cpuid + registry",
				check_status::informational
			);
		}

		// Ring-0-only probes. These are the EAC/BattlEye MSR/LBR surfaces;
		// reporting them as informational keeps the user-mode report honest
		// instead of pretending a ring-3 read succeeded.
		detail::add_finding(
			output,
			"ia32_tsc_adjust",
			"MSR 0x3B",
			"not readable from ring 3; requires a ring-0 helper",
			"rdmsr",
			check_status::informational
		);
		detail::add_finding(
			output,
			"ia32_debugctl_lbr",
			"MSR 0x1D9",
			"not readable from ring 3; requires a ring-0 helper",
			"rdmsr",
			check_status::informational
		);
		detail::add_finding(
			output,
			"vmcall_probe",
			"VMCALL",
			"not executed from ring 3; a VMCALL probe requires ring 0",
			"vmcall",
			check_status::informational
		);
		detail::add_finding(
			output,
			"invd_probe",
			"INVD",
			"not executed from ring 3; an INVD probe requires ring 0",
			"invd",
			check_status::informational
		);

		// CPU identity is informational context for the report.
		detail::add_finding(
			output,
			"cpu_vendor",
			"CPUID leaf 0",
			output.cpu.vendor + " | " + output.cpu.brand +
				" | family " + std::to_string( output.cpu.family ) +
				" model " + std::to_string( output.cpu.model ) +
				" stepping " + std::to_string( output.cpu.stepping ),
			"cpuid",
			check_status::informational
		);

		// VMAware. detected_enums() gives the per-technique list in one pass;
		// percentage()/conclusion() each run the collection again, so keep the
		// number of extra passes small.
		try {
			output.vmaware_technique_count = VM::technique_count( );
			const auto detected_enums = VM::detected_enums( );
			output.vmaware_detected_count = static_cast< unsigned >( detected_enums.size( ) );
			for ( const auto flag : detected_enums )
				output.vmaware_flags.push_back( VM::flag_to_string( flag ) );

			output.vmaware_percentage = VM::percentage( );
			output.vmaware_detected = output.vmaware_percentage >= 100;
			output.vmaware_brand = VM::brand( );
			output.vmaware_type = VM::type( );
			output.vmaware_conclusion = VM::conclusion( );
		}
		catch ( const std::exception& exception ) {
			detail::add_finding(
				output,
				"vmaware failure",
				"VMAware",
				std::string( "VMAware raised an exception: " ) + exception.what( ),
				"vmaware",
				check_status::informational
			);
		}

		if ( output.vmaware_detected_count ) {
			for ( const auto& flag : output.vmaware_flags ) {
				detail::add_finding(
					output,
					( "vmaware " + flag ).c_str( ),
					flag.c_str( ),
					"VMAware technique " + flag + " reported a positive",
					"vmaware",
					check_status::detected
				);
			}
		}

		detail::add_finding(
			output,
			"vmaware score",
			"VMAware",
			std::to_string( output.vmaware_detected_count ) + "/" +
				std::to_string( output.vmaware_technique_count ) +
				" techniques, " + std::to_string( output.vmaware_percentage ) +
				"% likelihood, " + output.vmaware_conclusion,
			"vmaware",
			output.vmaware_detected ? check_status::detected : check_status::informational
		);

		return output;
	}

	inline std::string to_text( const report& output ) {
		std::string text;
		text += "Hypervisor detection report\n";
		text += "===========================\n";
		text += "generated: " + output.timestamp + "\n";
		text += "cpu: " + output.cpu.vendor + " | " + output.cpu.brand + "\n";
		text += "cpuid: highest basic " + detail::hex32( output.cpu.max_basic_leaf ) +
			", highest extended " + detail::hex32( output.cpu.max_extended_leaf ) + "\n";
		text += "hypervisor bit: ";
		text += output.hv.present_bit ? "set" : "clear";
		if ( !output.hv.vendor.empty( ) )
			text += " | vendor \"" + output.hv.vendor + "\"";
		if ( output.hv.max_leaf )
			text += " | max leaf " + detail::hex32( output.hv.max_leaf );
		text += "\n";
		if ( !output.hv.interface_id.empty( ) )
			text += "hypervisor interface: \"" + output.hv.interface_id + "\"\n";
		if ( !output.hv.brand.empty( ) )
			text += "hypervisor brand: \"" + output.hv.brand + "\"\n";
		text += "\nchecks:\n";

		for ( const auto& entry : output.findings ) {
			const char* marker = "[i]";
			if ( entry.status == check_status::detected )
				marker = "[!]";
			else if ( entry.status == check_status::passed )
				marker = "[+]";

			text += std::string( marker ) + " " + entry.name;
			if ( !entry.subject.empty( ) )
				text += " (" + entry.subject + ")";
			text += ": " + entry.detail + "\n";
		}

		if ( !output.vmaware_flags.empty( ) ) {
			text += "\nvmaware flagged techniques:\n";
			for ( const auto& flag : output.vmaware_flags )
				text += "  - " + flag + "\n";
		}

		char summary[ 160 ]{ };
		std::snprintf(
			summary, sizeof( summary ),
			"\nsummary: %u detected, %u passed, %u informational\n",
			output.detected,
			output.passed,
			output.informational
		);
		text += summary;
		return text;
	}

	inline std::string to_json( const report& output ) {
		auto quote = [ ]( const std::string& value ) {
			return "\"" + detail::json_escape( value ) + "\"";
		};

		std::string json = "{\n";
		json += "  \"generated\": " + quote( output.timestamp ) + ",\n";
		json += "  \"cpu\": {\n";
		json += "    \"vendor\": " + quote( output.cpu.vendor ) + ",\n";
		json += "    \"brand\": " + quote( output.cpu.brand ) + ",\n";
		json += "    \"max_basic_leaf\": " + std::to_string( output.cpu.max_basic_leaf ) + ",\n";
		json += "    \"max_extended_leaf\": " + std::to_string( output.cpu.max_extended_leaf ) + ",\n";
		json += "    \"family\": " + std::to_string( output.cpu.family ) + ",\n";
		json += "    \"model\": " + std::to_string( output.cpu.model ) + ",\n";
		json += "    \"stepping\": " + std::to_string( output.cpu.stepping ) + "\n";
		json += "  },\n";
		json += "  \"hypervisor\": {\n";
		json += "    \"present_bit\": ";
		json += output.hv.present_bit ? "true" : "false";
		json += ",\n";
		json += "    \"max_leaf\": " + std::to_string( output.hv.max_leaf ) + ",\n";
		json += "    \"vendor\": " + quote( output.hv.vendor ) + ",\n";
		json += "    \"interface\": " + quote( output.hv.interface_id ) + ",\n";
		json += "    \"brand\": " + quote( output.hv.brand ) + "\n";
		json += "  },\n";
		json += "  \"timing\": {\n";
		json += "    \"cpuid_ns\": " + std::to_string( output.timing.cpuid_ns ) + ",\n";
		json += "    \"fyl2xp1_ns\": " + std::to_string( output.timing.fyl2xp1_ns ) + ",\n";
		json += "    \"cpuid_cycles\": " + std::to_string( output.timing.cpuid_cycles ) + ",\n";
		json += "    \"rdtsc_cycles\": " + std::to_string( output.timing.rdtsc_cycles ) + ",\n";
		json += "    \"profile_detected\": ";
		json += output.timing.profile_detected ? "true" : "false";
		json += "\n  },\n";
		json += "  \"topology\": {\n";
		json += "    \"os_logical\": " + std::to_string( output.topology.os_logical ) + ",\n";
		json += "    \"os_packages\": " + std::to_string( output.topology.os_packages ) + ",\n";
		json += "    \"smt_shift\": " + std::to_string( output.topology.smt_shift ) + ",\n";
		json += "    \"smt_count\": " + std::to_string( output.topology.smt_count ) + ",\n";
		json += "    \"core_shift\": " + std::to_string( output.topology.core_shift ) + ",\n";
		json += "    \"core_count\": " + std::to_string( output.topology.core_count ) + ",\n";
		json += "    \"initial_apic_id\": " + std::to_string( output.topology.initial_apic_id ) + "\n";
		json += "  },\n";
		json += "  \"frequency\": {\n";
		json += "    \"nominal_mhz\": " + std::to_string( output.nominal_mhz ) + ",\n";
		json += "    \"cpuid_base_mhz\": " + std::to_string( output.cpuid_base_mhz ) + ",\n";
		json += "    \"cpuid_max_mhz\": " + std::to_string( output.cpuid_max_mhz ) + ",\n";
		json += "    \"cpuid_bus_mhz\": " + std::to_string( output.cpuid_bus_mhz ) + "\n";
		json += "  },\n";
		json += "  \"vmaware\": {\n";
		json += "    \"detected\": ";
		json += output.vmaware_detected ? "true" : "false";
		json += ",\n";
		json += "    \"percentage\": " + std::to_string( output.vmaware_percentage ) + ",\n";
		json += "    \"detected_count\": " + std::to_string( output.vmaware_detected_count ) + ",\n";
		json += "    \"technique_count\": " + std::to_string( output.vmaware_technique_count ) + ",\n";
		json += "    \"brand\": " + quote( output.vmaware_brand ) + ",\n";
		json += "    \"type\": " + quote( output.vmaware_type ) + ",\n";
		json += "    \"conclusion\": " + quote( output.vmaware_conclusion ) + ",\n";
		json += "    \"flagged\": [";
		for ( auto index = std::size_t{ 0 }; index < output.vmaware_flags.size( ); index++ ) {
			if ( index )
				json += ", ";
			json += quote( output.vmaware_flags[ index ] );
		}
		json += "]\n  },\n";
		json += "  \"summary\": { \"detected\": " + std::to_string( output.detected ) +
			", \"passed\": " + std::to_string( output.passed ) +
			", \"informational\": " + std::to_string( output.informational ) + " },\n";
		json += "  \"findings\": [\n";
		for ( auto index = std::size_t{ 0 }; index < output.findings.size( ); index++ ) {
			const auto& entry = output.findings[ index ];
			json += "    { \"name\": " + quote( entry.name ) +
				", \"subject\": " + quote( entry.subject ) +
				", \"detail\": " + quote( entry.detail ) +
				", \"method\": " + quote( entry.method ) +
				", \"status\": " + quote( detail::status_name( entry.status ) ) + " }";
			if ( index + 1 < output.findings.size( ) )
				json += ",";
			json += "\n";
		}
		json += "  ]\n}\n";
		return json;
	}

	inline int exit_code( const report& output ) {
		return output.detected ? 1 : 0;
	}
}
