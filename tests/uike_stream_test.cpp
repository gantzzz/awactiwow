#include "aw/uike_stream.hpp"
#include "aw/framing.hpp"

#include <algorithm>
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
}  // namespace
int main(){
    const Bytes p1{0x11,0x22,0x33},p2{0xaa,0xbb};
    const auto f1=aw::encode_uike_packet(p1),f2=aw::encode_uike_packet(p2);
    aw::UikeStreamDecoder decoder;
    check(decoder.push({}).empty(),"empty push");
    for(std::size_t split=0;split<f1.size();++split){
        decoder.reset();check(decoder.push({f1.data(),split}).empty(),"partial withheld");
        auto complete=decoder.push({f1.data()+split,f1.size()-split});
        check(complete.size()==1 && complete[0]==p1,"every byte split");
    }
    Bytes combined=f1;combined.insert(combined.end(),f2.begin(),f2.end());
    auto frames=decoder.push(combined);
    check(frames.size()==2 && frames[0]==p1 && frames[1]==p2,"multiple frames");
    auto bad=f1;bad.back()^=1;
    combined=f1;combined.insert(combined.end(),bad.begin(),bad.end());
    rejects([&]{(void)decoder.push(combined);},"bad second frame drops entire batch");
    check(decoder.poisoned() && decoder.buffered_bytes()==0,"checksum poisons and clears");
    rejects([&]{(void)decoder.push(f1);},"poison stays until reset");
    decoder.reset();check(decoder.push(f1).size()==1,"reset recovers");
    rejects([&]{(void)decoder.push(Bytes(2049,0));},"chunk bound");
    check(decoder.poisoned(),"oversized chunk poisons");decoder.reset();
    rejects([&]{(void)decoder.push(Bytes{4,0x41,0x01});},"declared profile maximum exceeded");
    decoder.reset();const Bytes large_payload(aw::UikeStreamDecoder::kMaxPayloadLength,0x7f);
    const auto large=aw::encode_uike_packet(large_payload);
    std::vector<Bytes> accumulated;
    for(std::size_t i=0;i<large.size();i+=aw::UikeStreamDecoder::kMaxChunkLength){
        auto count=std::min(aw::UikeStreamDecoder::kMaxChunkLength,large.size()-i);
        auto out=decoder.push({large.data()+i,count});accumulated.insert(accumulated.end(),out.begin(),out.end());
    }
    check(accumulated.size()==1 && accumulated[0]==large_payload,"max profile frame in bounded chunks");
    check(decoder.buffered_bytes()==0,"buffer drained");
    return failures==0?EXIT_SUCCESS:EXIT_FAILURE;
}
