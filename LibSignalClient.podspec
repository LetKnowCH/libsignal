#
# Copyright 2020-2022 Signal Messenger, LLC.
# SPDX-License-Identifier: AGPL-3.0-only
#

Pod::Spec.new do |s|
  s.name             = 'LibSignalClient'
  s.version          = '0.94.1-letknow.1'
  s.summary          = 'A Swift wrapper library for communicating with the Signal messaging service.'

  s.homepage         = 'https://github.com/LetKnowCH/libsignal'
  s.license          = 'AGPL-3.0-only'
  s.author           = 'Signal Messenger LLC'
  s.source           = { :git => 'https://github.com/LetKnowCH/libsignal.git', :tag => "v#{s.version}" }
  s.libraries        = 'c++'

  s.swift_version    = '5'
  s.platform         = :ios, '15.0'

  s.source_files = ['swift/Sources/**/*.swift', 'swift/Sources/**/*.m']
  s.preserve_paths = [
    'swift/Sources/SignalFfi',
    'prebuilt/libsignal-client-ios-build-v0.94.1-letknow.2.tar.gz',
    'acknowledgments/acknowledgments-ios.plist',
  ]

  pod_target_xcconfig = {
      'HEADER_SEARCH_PATHS' => '$(PODS_TARGET_SRCROOT)/swift/Sources/SignalFfi',
      # Duplicate this here to make sure the search path is passed on to Swift dependencies.
      'SWIFT_INCLUDE_PATHS' => '$(HEADER_SEARCH_PATHS)',

      'LIBSIGNAL_FFI_BUILD_PATH' => 'target/$(CARGO_BUILD_TARGET)/release',
      # Store libsignal_ffi.a builds in a project-wide directory
      # because we keep simulator and device builds next to each other.
      'LIBSIGNAL_FFI_TEMP_DIR' => '$(PROJECT_TEMP_DIR)/libsignal_ffi_bundled_49b3b06',
      'LIBSIGNAL_FFI_LIB_TO_LINK' => '$(LIBSIGNAL_FFI_TEMP_DIR)/$(LIBSIGNAL_FFI_BUILD_PATH)/libsignal_ffi.a',

      # Make sure we link the static library, not a dynamic one.
      'OTHER_LDFLAGS' => '$(LIBSIGNAL_FFI_LIB_TO_LINK)',

      'CARGO_BUILD_TARGET[sdk=iphonesimulator*][arch=arm64]' => 'aarch64-apple-ios-sim',
      'CARGO_BUILD_TARGET[sdk=iphonesimulator*][arch=*]' => 'x86_64-apple-ios',
      'CARGO_BUILD_TARGET[sdk=iphoneos*][arch=arm64e]' => 'arm64e-apple-ios',
      'CARGO_BUILD_TARGET[sdk=iphoneos*]' => 'aarch64-apple-ios',
      # Presently, there's no special SDK or arch for maccatalyst,
      # so we need to hackily use the "IS_MACCATALYST" build flag
      # to set the appropriate cargo target
      'CARGO_BUILD_TARGET_MAC_CATALYST_ARM_' => 'aarch64-apple-darwin',
      'CARGO_BUILD_TARGET_MAC_CATALYST_ARM_YES' => 'aarch64-apple-ios-macabi',
      'CARGO_BUILD_TARGET[sdk=macosx*][arch=arm64]' => '$(CARGO_BUILD_TARGET_MAC_CATALYST_ARM_$(IS_MACCATALYST))',
      'CARGO_BUILD_TARGET_MAC_CATALYST_X86_' => 'x86_64-apple-darwin',
      'CARGO_BUILD_TARGET_MAC_CATALYST_X86_YES' => 'x86_64-apple-ios-macabi',
      'CARGO_BUILD_TARGET[sdk=macosx*][arch=*]' => '$(CARGO_BUILD_TARGET_MAC_CATALYST_X86_$(IS_MACCATALYST))',

      'ARCHS[sdk=iphonesimulator*]' => 'x86_64 arm64',
      'ARCHS[sdk=iphoneos*]' => 'arm64',
  }
  user_target_xcconfig = {}

  if ENV['LIBSIGNAL_TESTING_ONLY_ACTIVE_ARCH']
    pod_target_xcconfig['ONLY_ACTIVE_ARCH'] = 'YES'
    user_target_xcconfig['ONLY_ACTIVE_ARCH'] = 'YES'
  end
  # This pod does not currently support explicit modules, but clients should specify that explicitly.
  # `pod lib lint` doesn't provide that opportunity though.
  if ENV['LIBSIGNAL_TESTING_DISABLE_EXPLICIT_MODULES']
    user_target_xcconfig['SWIFT_ENABLE_EXPLICIT_MODULES'] = 'NO'
  end

  s.pod_target_xcconfig = pod_target_xcconfig
  s.user_target_xcconfig = user_target_xcconfig

  s.script_phases = [
    { name: 'Verify and extract bundled iOS FFI',
      execution_position: :before_compile,
      input_files: ['$(PODS_TARGET_SRCROOT)/prebuilt/libsignal-client-ios-build-v0.94.1-letknow.2.tar.gz'],
      output_files: ['$(LIBSIGNAL_FFI_LIB_TO_LINK)'],
      script: %q{
        set -eu
        expected=6dca4268a08c73213c3c7b15b0591b49393067a388e940fc0cf2ec6ed850d26b
        actual=$(shasum -a 256 "$SCRIPT_INPUT_FILE_0")
        [ "${actual%% *}" = "$expected" ] || { echo "error: Invalid bundled FFI checksum"; exit 1; }
        case "$CARGO_BUILD_TARGET" in
          aarch64-apple-ios|aarch64-apple-ios-sim|x86_64-apple-ios) ;;
          *) echo "error: Unsupported iOS FFI target $CARGO_BUILD_TARGET"; exit 1 ;;
        esac
        mkdir -p "$(dirname "$LIBSIGNAL_FFI_LIB_TO_LINK")"
        tar -xOf "$SCRIPT_INPUT_FILE_0" "target/$CARGO_BUILD_TARGET/release/libsignal_ffi.a" > "$LIBSIGNAL_FFI_LIB_TO_LINK"
        test -s "$LIBSIGNAL_FFI_LIB_TO_LINK"
      },
    }
  ]

  s.test_spec 'Tests' do |test_spec|
    test_spec.source_files = 'swift/Tests/*/*.swift'
    test_spec.preserve_paths = [
      'swift/Tests/*/Resources',
    ]
    test_spec.resources = ['swift/Tests/*/Resources/cdsi_nitro_*']
    test_pod_target_xcconfig = {
      # Don't also link into the test target.
      'LIBSIGNAL_FFI_LIB_TO_LINK' => '',
    }
    test_spec.pod_target_xcconfig = test_pod_target_xcconfig

    # Ideally we'd do this at run time, not configuration time, but CocoaPods doesn't make that easy.
    # This is good enough.
    test_spec.scheme = {
      environment_variables: ENV.select { |name, value| name.start_with?('LIBSIGNAL_TESTING_') }
    }
  end
end
