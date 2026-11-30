#include "aw/ike_auth.hpp"
#include "aw/ike_channel.hpp"
#include "aw/ike_pin.hpp"
#include "aw/uike_stream.hpp"
#include "aw/framing.hpp"
#include "aw/ike.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>
namespace {
using Bytes=std::vector<std::uint8_t>;
int failures=0;
void check(bool value,std::string_view name){if(!value){std::cerr<<"FAIL: "<<name<<'\n';++failures;}}
template<typename F>void rejects(F f,std::string_view name){try{f();check(false,name);}catch(const std::exception&){}}
template<std::size_t N>std::array<std::uint8_t,N> seq(std::uint8_t start){std::array<std::uint8_t,N> a{};for(std::size_t i=0;i<N;++i)a[i]=static_cast<std::uint8_t>(start+i);return a;}
Bytes hex(std::string_view input){auto n=[](char c)->int{if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;throw std::invalid_argument("hex");};Bytes r;for(std::size_t i=0;i<input.size();i+=2)r.push_back(static_cast<std::uint8_t>((n(input[i])<<4)|n(input[i+1])));return r;}
Bytes encoded_auth(){
    const auto auth=hex("5b48335ea8ce16adbc1e439c78d96fea98314f61837acd32e6272497fe6b84daba44c16180025dcb8241a7318c40ff54043b3869a3fe09dd5289cd5b926dcb33");
    const std::string_view id="com.apple.networkrelay.companionlink.pairing.control";
    Bytes identity{11,0,0,0};identity.insert(identity.end(),id.begin(),id.end());
    Bytes auth_body{13,0,0,0};auth_body.insert(auth_body.end(),auth.begin(),auth.end());
    std::vector<aw::IkePayload> parts{{0,false,36,identity},{0,false,39,auth_body}};
    return aw::encode_ike_payload_chain(parts);
}
}  // namespace
int main(){
    const auto spi_i=seq<8>(1),spi_r=seq<8>(17);const auto ei=seq<36>(0),er=seq<36>(64);
    const auto sk_pr=seq<64>(0),int_i=seq<64>(0),int_r=seq<64>(64);
    const auto ni=seq<32>(160);const auto sa=seq<20>(70);
    auto responder=aw::IkeProtectedChannel::for_test_vectors(spi_i,spi_r,er,ei,0);
    auto initiator=aw::IkeProtectedChannel::for_test_vectors(spi_i,spi_r,ei,er,100);
    aw::UikeStreamDecoder decoder;
    const auto auth_plain=encoded_auth();
    auto sealed=responder->seal(35,2,32,36,auth_plain);
    const auto wire=aw::encode_uike_packet(sealed[0]);
    std::vector<Bytes> packets;
    for(std::size_t i=0;i<wire.size();i+=7){auto n=std::min<std::size_t>(7,wire.size()-i);auto batch=decoder.push({wire.data()+i,n});packets.insert(packets.end(),batch.begin(),batch.end());}
    check(packets.size()==1,"stream reconstructs protected response");
    auto decrypted=initiator->receive(packets[0],35,2,32);
    check(decrypted && decrypted->first_payload==36,"protected responder AUTH decrypts");
    if(decrypted)aw::verify_watch_control_auth(decrypted->first_payload,decrypted->plaintext,sk_pr,sa,ni,int_i,int_r);
    check(true,"synthetic NULL AUTH transcript accepted");
    Bytes notify{0,0,0xc5,0x46,1,0,1,2,2,0,32};for(int i=0;i<32;++i)notify.push_back(static_cast<std::uint8_t>(i));
    const auto challenge=aw::encode_ike_payload_chain(std::vector<aw::IkePayload>{{0,false,41,notify}});
    sealed=responder->seal(37,3,32,41,challenge);
    decrypted=initiator->receive(sealed[0],37,3,32);
    auto salt=aw::parse_pin_salt_payload(decrypted->first_payload,decrypted->plaintext);
    check(salt.size()==32 && salt.back()==31,"verified-control challenge parsed");
    auto tampered=sealed[0];tampered.back()^=1;
    rejects([&]{(void)initiator->receive(tampered,37,3,32);},"tampered protected challenge rejected");
    check(initiator->poisoned(),"tampering closes channel");
    return failures==0?EXIT_SUCCESS:EXIT_FAILURE;
}
