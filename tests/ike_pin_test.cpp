#include "aw/ike_pin.hpp"
#include "aw/ike.hpp"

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
Bytes salt_notify(std::uint8_t method=2,std::size_t salt_size=32){
    Bytes body{0,0,0xc5,0x46,1,0,1,method,2,static_cast<std::uint8_t>(salt_size>>8U),static_cast<std::uint8_t>(salt_size)};
    for(std::size_t i=0;i<salt_size;++i)body.push_back(static_cast<std::uint8_t>(i));
    return body;
}
Bytes chain(std::vector<aw::IkePayload> parts){return aw::encode_ike_payload_chain(parts);}
}  // namespace
int main(){
    check(aw::encode_pin_select_payload()==Bytes({0,0,0,12,0,0,0xc5,0x45,1,0,1,2}),"exact inner PIN request");
    auto notify=salt_notify();
    auto plain=chain({{0,false,41,notify}});
    auto salt=aw::parse_pin_salt_payload(41,plain);
    check(salt.size()==32 && salt.front()==0 && salt.back()==31,"authenticated challenge salt");
    check(aw::parse_pin_salt_payload(41,chain({{0,false,41,salt_notify(2,256)}})).size()==256,"max salt accepted");
    rejects([&]{(void)aw::parse_pin_salt_payload(41,chain({{0,false,41,salt_notify(1)}}));},"wrong method");
    rejects([&]{(void)aw::parse_pin_salt_payload(41,chain({{0,false,41,salt_notify(2,31)}}));},"short salt");
    rejects([&]{(void)aw::parse_pin_salt_payload(41,chain({{0,false,41,salt_notify(2,257)}}));},"long salt");
    auto dup=notify;dup.insert(dup.end(),{1,0,1,2});
    rejects([&]{(void)aw::parse_pin_salt_payload(41,chain({{0,false,41,dup}}));},"duplicate method");
    rejects([&]{(void)aw::parse_pin_salt_payload(41,chain({{0,false,41,notify},{0,false,41,notify}}));},"duplicate notification");
    dup=notify;dup.pop_back();
    rejects([&]{(void)aw::parse_pin_salt_payload(41,chain({{0,false,41,dup}}));},"truncated salt TLV");
    rejects([&]{(void)aw::parse_pin_salt_payload(250,chain({{0,true,250,{}},{0,false,41,notify}}));},"unknown critical");
    rejects([&]{(void)aw::parse_pin_salt_payload(41,chain({{0,false,41,{0,0,0,1}},{0,false,41,notify}}));},"error notification");
    check(aw::parse_pin_salt_payload(250,chain({{0,false,250,{}},{0,false,41,notify}}))==salt,"noncritical extension ignored");
    return failures==0?EXIT_SUCCESS:EXIT_FAILURE;
}
