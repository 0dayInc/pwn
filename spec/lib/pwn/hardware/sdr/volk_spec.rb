# frozen_string_literal: true

require 'spec_helper'

describe PWN::Hardware::SDR::Volk do
  it 'handles a missing shared library without native calls' do
    allow(described_class).to receive(:available?).and_return(false)
    expect { described_class.unpack_s16le(data: '') }.to raise_error(RuntimeError, /libvolk not available/)
    expect { described_class.accumulate(samples: []) }.to raise_error(RuntimeError, /libvolk not available/)
  end

  it 'should display information for authors' do
    expect(PWN::Hardware::SDR::Volk).to respond_to :authors
  end

  it 'should display information for existing help method' do
    expect(PWN::Hardware::SDR::Volk).to respond_to :help
  end

  it 'should respond to available?' do
    expect(PWN::Hardware::SDR::Volk).to respond_to :available?
  end

  it 'should unpack s16le to unit-range floats', :volk_integration do
    expect(described_class.available?).to be(true), 'Install libvolk and make it visible to the dynamic loader (PWN_TEST_VOLK=1).'

    raw = [0, 16_384, -16_384, 32_767].pack('s<*')
    out = PWN::Hardware::SDR::Volk.unpack_s16le(data: raw)
    expect(out.length).to eq(4)
    expect(out[0]).to be_within(1e-5).of(0.0)
    expect(out[1]).to be_within(1e-3).of(0.5)
    expect(out[2]).to be_within(1e-3).of(-0.5)
    expect(out[3]).to be_within(1e-3).of(1.0)
  end

  it 'should accumulate floats', :volk_integration do
    expect(described_class.available?).to be(true), 'Install libvolk and make it visible to the dynamic loader (PWN_TEST_VOLK=1).'

    sum = PWN::Hardware::SDR::Volk.accumulate(samples: [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0])
    expect(sum).to be_within(1e-4).of(36.0)
  end
end
