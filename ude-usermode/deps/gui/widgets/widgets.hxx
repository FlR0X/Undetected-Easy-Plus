#pragma once

namespace render {
	void draw_callback( c_renderer& renderer ) {
		static rect_t panel{
			0.0f, 0.0f,
			static_cast< float >( overlay_window_width ),
			static_cast< float >( overlay_window_height )
		};
		constexpr auto corner_radius = 17.0f;
		constexpr auto icon_size = 42.0f;
		constexpr auto top_bar_height = 52.0f;
		static auto shield = renderer.load_image( L"assets\\shield.png" );
		static bool dragging = false;
		static bool button_was_down = false;
		static point_t drag_offset{ };
		static widgets::stages::c_dashboard_stage dashboard_stage;
		static auto current_stage = widgets::stage_t::dashboard;

		POINT screen_cursor{ };
		GetCursorPos( &screen_cursor );
		const auto window_origin = renderer.window_origin( );
		const point_t cursor{
			static_cast< float >( screen_cursor.x ) - window_origin.x,
			static_cast< float >( screen_cursor.y ) - window_origin.y
		};
		const auto button_down = ( GetAsyncKeyState( VK_LBUTTON ) & 0x8000 ) != 0;
		const auto button_pressed = button_down && !button_was_down;
		const rect_t top_bar{ panel.x, panel.y, panel.width, top_bar_height };
		auto contains = [ & ]( rect_t area ) {
			return cursor.x >= area.x && cursor.x < area.x + area.width &&
				cursor.y >= area.y && cursor.y < area.y + area.height;
		};

		if ( button_pressed && contains( top_bar ) ) {
			dragging = true;
			drag_offset = { cursor.x - panel.x, cursor.y - panel.y };
		}
		if ( !button_down )
			dragging = false;

		if ( dragging ) {
			const auto virtual_left = static_cast< float >( GetSystemMetrics( SM_XVIRTUALSCREEN ) );
			const auto virtual_top = static_cast< float >( GetSystemMetrics( SM_YVIRTUALSCREEN ) );
			const auto available_width = static_cast< float >( GetSystemMetrics( SM_CXVIRTUALSCREEN ) );
			const auto available_height = static_cast< float >( GetSystemMetrics( SM_CYVIRTUALSCREEN ) );
			const auto maximum_x = virtual_left + ( available_width > panel.width ? available_width - panel.width : 0.0f );
			const auto maximum_y = virtual_top + ( available_height > panel.height ? available_height - panel.height : 0.0f );
			auto target_x = static_cast< float >( screen_cursor.x ) - drag_offset.x;
			auto target_y = static_cast< float >( screen_cursor.y ) - drag_offset.y;
			target_x = target_x < virtual_left ? virtual_left : ( target_x > maximum_x ? maximum_x : target_x );
			target_y = target_y < virtual_top ? virtual_top : ( target_y > maximum_y ? maximum_y : target_y );
			renderer.move_window( { target_x, target_y } );
		}
		button_was_down = button_down;

		renderer.interactive_area( panel );
		renderer.filled_rounded_rectangle(
			panel, corner_radius, color_t::from_rgba( 24, 24, 24 )
		);
		constexpr auto border_thickness = 1.5f;
		const rect_t inner_panel{
			panel.x + border_thickness,
			panel.y + border_thickness,
			panel.width - border_thickness * 2.0f,
			panel.height - border_thickness * 2.0f
		};
		renderer.filled_rounded_rectangle(
			inner_panel,
			corner_radius - border_thickness,
			color_t::from_rgba( 24, 24, 24 )
		);

		if ( renderer.push_rounded_clip( inner_panel, corner_radius - border_thickness ) ) {
			auto draw_corner_glow = [ & ]( point_t center ) {
				renderer.filled_circle( center, 260.0f, color_t::from_rgba( 124, 58, 237, 8 ) );
				renderer.filled_circle( center, 220.0f, color_t::from_rgba( 124, 58, 237, 10 ) );
				renderer.filled_circle( center, 180.0f, color_t::from_rgba( 124, 58, 237, 13 ) );
				renderer.filled_circle( center, 140.0f, color_t::from_rgba( 124, 58, 237, 16 ) );
			};
			draw_corner_glow( { panel.x - 8.0f, panel.y + panel.height + 8.0f } );
			draw_corner_glow( { panel.x + panel.width + 8.0f, panel.y - 8.0f } );

			constexpr auto dot_spacing = 20.0f;
			constexpr auto outer_dot_radius = 3.0f;
			constexpr auto inner_dot_radius = 2.0f;
			constexpr std::size_t dot_layer_count = 5;
			static std::array< std::vector< point_t >, dot_layer_count > dot_layers;
			static bool dot_layers_ready = false;
			if ( !dot_layers_ready ) {
				const point_t pattern_center{ inner_panel.width * 0.5f, inner_panel.height * 0.5f };
				const auto maximum_distance = std::sqrt(
					pattern_center.x * pattern_center.x + pattern_center.y * pattern_center.y
				);
				for ( auto y = 0.0f; y < inner_panel.height; y += dot_spacing ) {
					for ( auto x = 0.0f; x < inner_panel.width; x += dot_spacing ) {
						const auto dx = x - pattern_center.x;
						const auto dy = y - pattern_center.y;
						const auto distance = std::sqrt( dx * dx + dy * dy );
						const auto distance_fade = ( std::max )( 0.0f, 1.0f - distance / maximum_distance );
						const auto alpha = 0.1f * distance_fade;
						if ( alpha <= 0.005f )
							continue;

						// Quantize the radial fade once so the per-frame pass only
						// changes brush state a handful of times. The old version
						// pulsed every dot with its own sin() and brush color,
						// which turned the background into ~1,300 draw calls/frame.
						auto layer = static_cast< std::size_t >( alpha * ( static_cast< float >( dot_layer_count ) / 0.1f ) );
						if ( layer >= dot_layer_count )
							layer = dot_layer_count - 1;
						dot_layers[ layer ].push_back( {
							inner_panel.x + x + 1.0f,
							inner_panel.y + y + 1.0f
						} );
					}
				}
				dot_layers_ready = true;
			}

			constexpr std::uint8_t dot_layer_alpha[ dot_layer_count ] = { 6, 11, 16, 21, 26 };
			for ( auto layer = 0ul; layer < dot_layer_count; layer++ ) {
				if ( dot_layers[ layer ].empty( ) )
					continue;

				const auto alpha = dot_layer_alpha[ layer ];
				for ( const auto& dot : dot_layers[ layer ] ) {
					renderer.filled_circle(
						dot, outer_dot_radius, color_t::from_rgba( 139, 92, 246, alpha )
					);
				}
				for ( const auto& dot : dot_layers[ layer ] ) {
					renderer.filled_circle(
						dot, inner_dot_radius, color_t::from_rgba( 24, 24, 24, alpha )
					);
				}
			}
			renderer.pop_clip( );
		}

		const rect_t icon{
			inner_panel.x + 45.0f,
			inner_panel.y + 15.0f,
			icon_size,
			icon_size
		};
		renderer.draw_image( shield, icon );
		const rect_t title_area{
			icon.x + icon.width + 8.0f,
			icon.y - 1.0f,
			300.0f,
			icon.height - 1.0f
		};
		constexpr point_t title_outline_offsets[] = {
			{ -1.0f, -1.0f }, { 0.0f, -1.0f }, { 1.0f, -1.0f },
			{ -1.0f,  0.0f },                     { 1.0f,  0.0f },
			{ -1.0f,  1.0f }, { 0.0f,  1.0f }, { 1.0f,  1.0f }
		};
		for ( auto offset : title_outline_offsets ) {
			auto outlined_area = title_area;
			outlined_area.x += offset.x;
			outlined_area.y += offset.y;
			renderer.text(
				L"Undetected Easy+", outlined_area, 26.0f, color_t::from_rgba( 24, 24, 24 ),
				text_align_t::left, fonts::bold_medium, DWRITE_FONT_WEIGHT_MEDIUM
			);
		}
		renderer.text(
			L"Undetected Easy+", title_area, 26.0f, color_t::from_rgba( 139, 92, 246 ),
			text_align_t::left, fonts::bold_medium, DWRITE_FONT_WEIGHT_MEDIUM
		);

		if ( current_stage == widgets::stage_t::dashboard )
			dashboard_stage.draw( renderer, panel, cursor, button_pressed );
	}
}
