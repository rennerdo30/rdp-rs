// Native macOS adapters. No device is opened until the user enables sharing.
#import <AppKit/AppKit.h>
#import <AVFoundation/AVFoundation.h>
#import <AudioToolbox/AudioToolbox.h>
#import <CoreAudio/CoreAudio.h>
#import <VideoToolbox/VideoToolbox.h>
#import <Security/Security.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <stdatomic.h>

typedef struct { uint8_t *data; size_t len; } RMBytes;
static _Thread_local char last_error[1024];
const char *rm_error(void) { return last_error; }
static int fail(NSString *message) {
    snprintf(last_error, sizeof(last_error), "%s", message.UTF8String ?: "macOS operation failed");
    return -1;
}
static int status_error(const char *op, OSStatus status) {
    return fail([NSString stringWithFormat:@"%s failed (%d)", op, (int)status]);
}
static RMBytes bytes(NSData *data) {
    RMBytes out = {0};
    if (data.length) {
        out.data = malloc(data.length);
        if (out.data) { memcpy(out.data, data.bytes, data.length); out.len = data.length; }
    }
    return out;
}
static RMBytes json(id object) { return bytes([NSJSONSerialization dataWithJSONObject:object options:0 error:nil]); }
void rm_free(void *p) { free(p); }
static void on_main(dispatch_block_t block) {
    if (NSThread.isMainThread) block(); else dispatch_sync(dispatch_get_main_queue(), block);
}

// Native pasteboard: sequence numbers avoid launching a process on every tick.
uint32_t rm_clip_sequence(void) { @autoreleasepool { return (uint32_t)NSPasteboard.generalPasteboard.changeCount; } }
RMBytes rm_clip_text(void) { @autoreleasepool {
    NSString *text = [NSPasteboard.generalPasteboard stringForType:NSPasteboardTypeString];
    return bytes([text dataUsingEncoding:NSUTF8StringEncoding]);
} }
int rm_clip_set_text(const uint8_t *data, size_t length) { @autoreleasepool {
    NSString *text = [[NSString alloc] initWithBytes:data length:length encoding:NSUTF8StringEncoding];
    if (!text) return fail(@"Clipboard text is not UTF-8");
    NSPasteboard *pb = NSPasteboard.generalPasteboard;
    [pb clearContents];
    return [pb setString:text forType:NSPasteboardTypeString] ? 0 : fail(@"Cannot write pasteboard");
} }
RMBytes rm_clip_files(void) { @autoreleasepool {
    NSArray<NSURL *> *urls = [NSPasteboard.generalPasteboard readObjectsForClasses:@[NSURL.class]
         options:@{NSPasteboardURLReadingFileURLsOnlyKey:@YES}];
    NSMutableArray *paths = [NSMutableArray array];
    for (NSURL *url in urls) if (url.isFileURL) [paths addObject:url.path];
    return json(paths);
} }

// Dialogs are marshalled onto AppKit's main thread; the session worker never owns UI.
RMBytes rm_pick(int kind, const char *suggestion) { @autoreleasepool {
    __block NSArray *paths = @[];
    NSString *name = suggestion ? @(suggestion) : @"";
    on_main(^{ @autoreleasepool {
        if (kind == 1 || kind == 2 || kind == 3) {
            NSSavePanel *panel = NSSavePanel.savePanel;
            panel.nameFieldStringValue = name;
            if ([panel runModal] == NSModalResponseOK && panel.URL) paths = @[panel.URL.path];
        } else {
            NSOpenPanel *panel = NSOpenPanel.openPanel;
            panel.canChooseDirectories = kind == 0;
            panel.canChooseFiles = kind != 0;
            panel.allowsMultipleSelection = kind == 5;
            if ([panel runModal] == NSModalResponseOK) {
                NSMutableArray *result = [NSMutableArray array];
                for (NSURL *url in panel.URLs) [result addObject:url.path];
                paths = result;
            }
        }
    }});
    return json(paths);
} }
RMBytes rm_monitors(void) { @autoreleasepool {
    __block NSMutableArray *out = [NSMutableArray array];
    on_main(^{
        NSArray<NSScreen *> *screens = NSScreen.screens;
        CGFloat top = screens.count ? NSMaxY(screens[0].frame) : 0;
        for (NSScreen *screen in screens) {
            NSRect f = screen.frame, work = screen.visibleFrame;
            NSNumber *number = screen.deviceDescription[@"NSScreenNumber"];
            CGFloat scale = screen.backingScaleFactor;
            [out addObject:@{@"name":[NSString stringWithFormat:@"display-%@",number],
                @"left":@((int)(f.origin.x*scale)), @"top":@((int)((top-NSMaxY(f))*scale)),
                @"width":@((int)(f.size.width*scale)), @"height":@((int)(f.size.height*scale)),
                @"primary":(screen == screens.firstObject?@YES:@NO), @"scale":@((int)(100*scale)),
                @"work":@[@((int)(work.origin.x*scale)),@((int)((top-NSMaxY(work))*scale)),
                           @((int)(NSMaxX(work)*scale)),@((int)((top-work.origin.y)*scale))]}];
        }
    });
    return json(out);
} }
int rm_verify_certificate(const uint8_t *der, size_t len, const char *host) { @autoreleasepool {
    NSData *data = [NSData dataWithBytes:der length:len];
    SecCertificateRef cert = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)data);
    if (!cert) return fail(@"Invalid server certificate");
    SecPolicyRef policy = SecPolicyCreateSSL(true, (__bridge CFStringRef)@(host));
    SecTrustRef trust = NULL;
    OSStatus s = SecTrustCreateWithCertificates(cert, policy, &trust);
    CFRelease(cert); CFRelease(policy);
    if (s != errSecSuccess) return status_error("SecTrustCreate", s);
    // Do not block the session on a network fetch; use the system roots and cached intermediates.
    SecTrustSetNetworkFetchAllowed(trust, false);
    CFErrorRef error = NULL;
    bool ok = SecTrustEvaluateWithError(trust, &error);
    if (!ok) fail(error ? [(__bridge NSError *)error localizedDescription] : @"Certificate is not trusted");
    if (error) CFRelease(error);
    CFRelease(trust);
    return ok ? 0 : -1;
} }

// CoreAudio device identities stay stable when enumeration order changes.
static NSArray<NSDictionary *> *audio_devices(BOOL input) {
    AudioObjectPropertyAddress prop = {kAudioHardwarePropertyDevices,kAudioObjectPropertyScopeGlobal,kAudioObjectPropertyElementMain};
    UInt32 size = 0;
    if (AudioObjectGetPropertyDataSize(kAudioObjectSystemObject,&prop,0,NULL,&size)) return @[];
    NSMutableData *storage = [NSMutableData dataWithLength:size];
    if (AudioObjectGetPropertyData(kAudioObjectSystemObject,&prop,0,NULL,&size,storage.mutableBytes)) return @[];
    NSMutableArray *out = [NSMutableArray array];
    AudioDeviceID *devices = storage.mutableBytes;
    for (size_t i=0;i<size/sizeof(AudioDeviceID);i++) {
        AudioObjectPropertyAddress streams = {kAudioDevicePropertyStreams,input?kAudioDevicePropertyScopeInput:kAudioDevicePropertyScopeOutput,kAudioObjectPropertyElementMain};
        UInt32 n = 0;
        if (AudioObjectGetPropertyDataSize(devices[i],&streams,0,NULL,&n) || !n) continue;
        CFStringRef name = NULL, uid = NULL; UInt32 count = sizeof(CFStringRef);
        AudioObjectPropertyAddress p = {kAudioObjectPropertyName,kAudioObjectPropertyScopeGlobal,kAudioObjectPropertyElementMain};
        AudioObjectGetPropertyData(devices[i],&p,0,NULL,&count,&name);
        p.mSelector = kAudioDevicePropertyDeviceUID; count = sizeof(CFStringRef);
        AudioObjectGetPropertyData(devices[i],&p,0,NULL,&count,&uid);
        if (uid) [out addObject:@{@"name":name?(__bridge NSString *)name:@"Audio device",@"uid":(__bridge NSString *)uid}];
        if (name) CFRelease(name); if (uid) CFRelease(uid);
    }
    return out;
}
RMBytes rm_audio_devices(int input) { @autoreleasepool { return json(audio_devices(input != 0)); } }
static BOOL consent(AVMediaType type) {
    AVAuthorizationStatus s = [AVCaptureDevice authorizationStatusForMediaType:type];
    if (s == AVAuthorizationStatusAuthorized) return YES;
    if (s != AVAuthorizationStatusNotDetermined) return NO;
    // Only invoked after a shared device starts, never during discovery.
    dispatch_semaphore_t ready = dispatch_semaphore_create(0);
    __block BOOL allowed = NO;
    [AVCaptureDevice requestAccessForMediaType:type completionHandler:^(BOOL yes) { allowed=yes; dispatch_semaphore_signal(ready); }];
    dispatch_semaphore_wait(ready, DISPATCH_TIME_FOREVER);
    return allowed;
}
@interface RMAudio : NSObject {
@public
    AudioQueueRef queue;
    BOOL input;
    BOOL closing;
    NSMutableData *captured;
    NSMutableArray<NSValue *> *available;
    NSLock *lock;
}
@end
@implementation RMAudio
- (instancetype)init { if ((self=[super init])) { captured=[NSMutableData data]; available=[NSMutableArray array]; lock=[NSLock new]; } return self; }
- (void)dealloc { if(queue) { closing=YES; AudioQueueStop(queue,true); AudioQueueDispose(queue,true); } }
@end
static void output_done(void *context, AudioQueueRef q, AudioQueueBufferRef buffer) {
    RMAudio *a = (__bridge RMAudio *)context;
    [a->lock lock]; [a->available addObject:[NSValue valueWithPointer:buffer]]; [a->lock unlock];
}
static void input_ready(void *context, AudioQueueRef q, AudioQueueBufferRef buffer,
                        const AudioTimeStamp *time, UInt32 packets, const AudioStreamPacketDescription *descs) {
    RMAudio *a = (__bridge RMAudio *)context;
    [a->lock lock];
    if (a->captured.length + buffer->mAudioDataByteSize <= 2*1024*1024)
        [a->captured appendBytes:buffer->mAudioData length:buffer->mAudioDataByteSize];
    [a->lock unlock];
    if (!a->closing) AudioQueueEnqueueBuffer(q,buffer,0,NULL);
}
void *rm_audio_open(uint32_t rate, uint16_t channels, uint16_t bits, int input, uint32_t device) { @autoreleasepool {
    if (!rate || channels<1 || channels>2 || (bits!=8 && bits!=16)) { fail(@"Invalid PCM format"); return NULL; }
    if (input && !consent(AVMediaTypeAudio)) { fail(@"Microphone access denied. Enable Remora in System Settings → Privacy & Security → Microphone."); return NULL; }
    RMAudio *a = [RMAudio new]; a->input = input != 0;
    AudioStreamBasicDescription f = {0};
    f.mSampleRate=rate; f.mFormatID=kAudioFormatLinearPCM;
    f.mFormatFlags=kAudioFormatFlagIsPacked|(bits==16?kAudioFormatFlagIsSignedInteger:0);
    f.mBytesPerPacket=f.mBytesPerFrame=channels*(bits/8); f.mFramesPerPacket=1;
    f.mChannelsPerFrame=channels; f.mBitsPerChannel=bits;
    OSStatus s = input ? AudioQueueNewInput(&f,input_ready,(__bridge void *)a,NULL,NULL,0,&a->queue)
                       : AudioQueueNewOutput(&f,output_done,(__bridge void *)a,NULL,NULL,0,&a->queue);
    if(s) { status_error("AudioQueueNew",s); return NULL; }
    if(device != UINT32_MAX) {
        NSArray *devices=audio_devices(input != 0);
        if(device>=devices.count) { fail(@"Audio device disconnected"); return NULL; }
        CFStringRef uid=(__bridge CFStringRef)devices[device][@"uid"];
        s=AudioQueueSetProperty(a->queue,kAudioQueueProperty_CurrentDevice,&uid,sizeof(uid));
        if(s) { status_error("AudioQueue device",s); return NULL; }
    }
    for(int i=0;i<16;i++) {
        AudioQueueBufferRef b=NULL;
        s=AudioQueueAllocateBuffer(a->queue,input?MAX(256,rate*f.mBytesPerFrame/50):MAX(65536,rate*f.mBytesPerFrame/10),&b);
        if(s) { status_error("AudioQueue buffer",s); return NULL; }
        if(input) AudioQueueEnqueueBuffer(a->queue,b,0,NULL); else [a->available addObject:[NSValue valueWithPointer:b]];
    }
    s=AudioQueueStart(a->queue,NULL);
    if(s) { status_error("AudioQueueStart",s); return NULL; }
    return (__bridge_retained void *)a;
} }
int rm_audio_write(void *p, const uint8_t *data, size_t len) { @autoreleasepool {
    RMAudio *a=(__bridge RMAudio *)p;
    while(len) {
        [a->lock lock]; NSValue *v=a->available.lastObject; if(v) [a->available removeLastObject]; [a->lock unlock];
        if(!v) return 1; // bounded queue: drop overflow instead of blocking a session
        AudioQueueBufferRef b=v.pointerValue;
        size_t n=MIN(len,b->mAudioDataBytesCapacity);
        memcpy(b->mAudioData,data,n); b->mAudioDataByteSize=(UInt32)n;
        OSStatus s=AudioQueueEnqueueBuffer(a->queue,b,0,NULL);
        if(s) { [a->lock lock]; [a->available addObject:v]; [a->lock unlock]; return status_error("AudioQueueEnqueue",s); }
        data+=n; len-=n;
    }
    return 0;
} }
RMBytes rm_audio_read(void *p) { @autoreleasepool {
    RMAudio *a=(__bridge RMAudio *)p;
    [a->lock lock]; RMBytes out=bytes(a->captured); a->captured.length=0; [a->lock unlock]; return out;
} }
void rm_audio_close(void *p) { if(p) { @autoreleasepool { id a=CFBridgingRelease(p); (void)a; } } }

// H.264 Annex B access units -> VideoToolbox -> tightly packed NV12.
@interface RMH264 : NSObject {
@public VTDecompressionSessionRef session; CMVideoFormatDescriptionRef format;
    NSData *sps; NSData *pps; CVPixelBufferRef image;
}
@end
@implementation RMH264
- (void)dealloc { if(session) { VTDecompressionSessionInvalidate(session); CFRelease(session); } if(format) CFRelease(format); if(image) CVPixelBufferRelease(image); }
@end
void *rm_h264_new(void) { return (__bridge_retained void *)[RMH264 new]; }
static void decoded(void *context, void *source, OSStatus status, VTDecodeInfoFlags flags,
                    CVImageBufferRef image, CMTime time, CMTime duration) {
    RMH264 *d=(__bridge RMH264 *)context;
    if(status==0 && image) { if(d->image) CVPixelBufferRelease(d->image); d->image=CVPixelBufferRetain(image); }
}
static NSArray<NSData *> *nals(const uint8_t *p,size_t len) {
    NSMutableArray *result=[NSMutableArray array];
    size_t start=0; BOOL found=NO;
    for(size_t i=0;i+3<=len;) {
        size_t n=0;
        if(i+4<=len && !p[i] && !p[i+1] && !p[i+2] && p[i+3]==1) n=4;
        else if(!p[i] && !p[i+1] && p[i+2]==1) n=3;
        if(n) { if(found && i>start) [result addObject:[NSData dataWithBytes:p+start length:i-start]]; start=i+n; found=YES; i+=n; }
        else i++;
    }
    if(found && start<len) [result addObject:[NSData dataWithBytes:p+start length:len-start]];
    return result;
}
RMBytes rm_h264_decode(void *p,const uint8_t *input,size_t len,uint32_t *width,uint32_t *height,int *error) { @autoreleasepool {
    RMH264 *d=(__bridge RMH264 *)p; *error=0;
    NSArray<NSData *> *units=nals(input,len); NSMutableData *frame=[NSMutableData data]; BOOL changed=NO;
    for(NSData *nal in units) {
        uint8_t type=((const uint8_t *)nal.bytes)[0]&31;
        if(type==7) { changed|=![d->sps isEqual:nal]; d->sps=nal; }
        else if(type==8) { changed|=![d->pps isEqual:nal]; d->pps=nal; }
        else { uint32_t size=CFSwapInt32HostToBig((uint32_t)nal.length); [frame appendBytes:&size length:4]; [frame appendData:nal]; }
    }
    if(!units.count) { *error=fail(@"H.264 access unit has no Annex B NAL units"); return (RMBytes){0}; }
    if((changed || !d->session) && d->sps && d->pps) {
        if(d->session) { VTDecompressionSessionInvalidate(d->session); CFRelease(d->session); d->session=NULL; }
        if(d->format) { CFRelease(d->format); d->format=NULL; }
        const uint8_t *sets[]={d->sps.bytes,d->pps.bytes}; size_t sizes[]={d->sps.length,d->pps.length};
        OSStatus s=CMVideoFormatDescriptionCreateFromH264ParameterSets(NULL,2,sets,sizes,4,&d->format);
        if(s) { *error=status_error("H.264 format",s); return (RMBytes){0}; }
        CMVideoDimensions dims=CMVideoFormatDescriptionGetDimensions(d->format);
        if(dims.width<1 || dims.height<1 || dims.width>8192 || dims.height>8192) { *error=fail(@"H.264 dimensions exceed limit"); return (RMBytes){0}; }
        NSDictionary *attrs=@{(id)kCVPixelBufferPixelFormatTypeKey:@(kCVPixelFormatType_420YpCbCr8BiPlanarFullRange), (id)kCVPixelBufferIOSurfacePropertiesKey:@{}};
        VTDecompressionOutputCallbackRecord cb={decoded,(__bridge void *)d};
        s=VTDecompressionSessionCreate(NULL,d->format,NULL,(__bridge CFDictionaryRef)attrs,&cb,&d->session);
        if(s) { *error=status_error("VideoToolbox session",s); return (RMBytes){0}; }
        VTSessionSetProperty(d->session,kVTDecompressionPropertyKey_RealTime,kCFBooleanTrue);
    }
    if(!frame.length) return (RMBytes){0};
    if(!d->session) { *error=fail(@"H.264 picture arrived before SPS/PPS"); return (RMBytes){0}; }
    CMBlockBufferRef block=NULL; CMSampleBufferRef sample=NULL;
    OSStatus s=CMBlockBufferCreateWithMemoryBlock(NULL,NULL,frame.length,kCFAllocatorDefault,NULL,0,frame.length,0,&block);
    if(!s) s=CMBlockBufferReplaceDataBytes(frame.bytes,block,0,frame.length);
    size_t size=frame.length;
    if(!s) s=CMSampleBufferCreateReady(NULL,block,d->format,1,0,NULL,1,&size,&sample);
    if(!s) s=VTDecompressionSessionDecodeFrame(d->session,sample,0,NULL,NULL);
    if(!s) s=VTDecompressionSessionWaitForAsynchronousFrames(d->session);
    if(sample) CFRelease(sample); if(block) CFRelease(block);
    if(s) { *error=status_error("VideoToolbox decode",s); return (RMBytes){0}; }
    if(!d->image) return (RMBytes){0};
    CVPixelBufferRef image=d->image; d->image=NULL;
    CVPixelBufferLockBaseAddress(image,kCVPixelBufferLock_ReadOnly);
    size_t w=CVPixelBufferGetWidth(image), h=CVPixelBufferGetHeight(image), cw=(w+1)&~1, ch=(h+1)/2;
    NSMutableData *out=[NSMutableData dataWithLength:w*h+cw*ch]; uint8_t *dest=out.mutableBytes;
    for(int plane=0;plane<2;plane++) {
        size_t stride=CVPixelBufferGetBytesPerRowOfPlane(image,plane), row=plane?cw:w, rows=plane?ch:h;
        const uint8_t *src=CVPixelBufferGetBaseAddressOfPlane(image,plane);
        for(size_t y=0;y<rows;y++) { memcpy(dest,src+y*stride,row); dest+=row; }
    }
    CVPixelBufferUnlockBaseAddress(image,kCVPixelBufferLock_ReadOnly); CVPixelBufferRelease(image);
    *width=(uint32_t)w; *height=(uint32_t)h; return bytes(out);
} }
void rm_h264_close(void *p) { if(p) { id d=CFBridgingRelease(p); (void)d; } }

// AVCapture camera discovery does not request permission or open a device.
static NSArray<AVCaptureDevice *> *cameras(void) {
    return [AVCaptureDeviceDiscoverySession discoverySessionWithDeviceTypes:@[AVCaptureDeviceTypeBuiltInWideAngleCamera,AVCaptureDeviceTypeExternal]
        mediaType:AVMediaTypeVideo position:AVCaptureDevicePositionUnspecified].devices;
}
RMBytes rm_cameras(void) { @autoreleasepool {
    NSMutableArray *out=[NSMutableArray array];
    for(AVCaptureDevice *d in cameras()) [out addObject:@{@"name":d.localizedName,@"link":d.uniqueID}];
    return json(out);
} }
RMBytes rm_camera_formats(const char *link) { @autoreleasepool {
    AVCaptureDevice *device=[AVCaptureDevice deviceWithUniqueID:@(link)];
    NSMutableArray *out=[NSMutableArray array];
    for(AVCaptureDeviceFormat *f in device.formats) {
        CMVideoDimensions d=CMVideoFormatDescriptionGetDimensions(f.formatDescription);
        if(d.width<1 || d.height<1 || d.width>4096 || d.height>4096 || d.width%2 || d.height%2) continue;
        for(AVFrameRateRange *r in f.videoSupportedFrameRateRanges) {
            CMTime duration=(r.minFrameRate<=30 && r.maxFrameRate>=30)?CMTimeMake(1,30):r.minFrameDuration;
            if(duration.value<1 || duration.value>UINT32_MAX || duration.timescale<1 || r.minFrameRate>60) continue;
            NSDictionary *format=@{@"width":@(d.width),@"height":@(d.height),@"fps_num":@(duration.timescale),@"fps_den":@(duration.value)};
            if(![out containsObject:format]) [out addObject:format];
        }
    }
    return json(out);
} }
@interface RMCamera : NSObject<AVCaptureVideoDataOutputSampleBufferDelegate> {
@public AVCaptureSession *session; dispatch_queue_t queue; NSLock *lock; NSData *latest;
    int width,height;
}
@end
@implementation RMCamera
- (void)captureOutput:(AVCaptureOutput *)output didOutputSampleBuffer:(CMSampleBufferRef)sample fromConnection:(AVCaptureConnection *)connection {
    @autoreleasepool {
        CVPixelBufferRef image=CMSampleBufferGetImageBuffer(sample);
        if(!image || CVPixelBufferGetPlaneCount(image)!=2 || CVPixelBufferGetWidth(image)!=width || CVPixelBufferGetHeight(image)!=height) return;
        CVPixelBufferLockBaseAddress(image,kCVPixelBufferLock_ReadOnly);
        NSMutableData *data=[NSMutableData dataWithLength:(size_t)width*height*3/2]; uint8_t *dst=data.mutableBytes;
        for(int p=0;p<2;p++) {
            const uint8_t *src=CVPixelBufferGetBaseAddressOfPlane(image,p);
            size_t stride=CVPixelBufferGetBytesPerRowOfPlane(image,p), rows=p?height/2:height;
            for(size_t y=0;y<rows;y++) { memcpy(dst,src+y*stride,width); dst+=width; }
        }
        CVPixelBufferUnlockBaseAddress(image,kCVPixelBufferLock_ReadOnly);
        [lock lock]; latest=data; [lock unlock];
    }
}
- (void)dealloc { [session stopRunning]; }
@end
void *rm_camera_open(const char *link,int width,int height,int fps_num,int fps_den) { @autoreleasepool {
    if(width<1 || height<1 || width>4096 || height>4096 || width%2 || height%2 || fps_num<1 || fps_den<1) { fail(@"Invalid camera format"); return NULL; }
    if(!consent(AVMediaTypeVideo)) { fail(@"Camera access denied. Enable Remora in System Settings → Privacy & Security → Camera."); return NULL; }
    double fps=fps_den>0?(double)fps_num/fps_den:0;
    AVCaptureDevice *device=[AVCaptureDevice deviceWithUniqueID:@(link)];
    if(!device) { fail(@"Camera disconnected"); return NULL; }
    AVCaptureDeviceFormat *chosen=nil;
    for(AVCaptureDeviceFormat *f in device.formats) {
        CMVideoDimensions d=CMVideoFormatDescriptionGetDimensions(f.formatDescription);
        if(d.width!=width || d.height!=height) continue;
        for(AVFrameRateRange *r in f.videoSupportedFrameRateRanges)
            if(fps>=r.minFrameRate && fps<=r.maxFrameRate) chosen=f;
    }
    if(!chosen || fps<1 || width<1 || height<1 || width>4096 || height>4096) { fail(@"Camera format is unavailable"); return NULL; }
    NSError *error=nil;

    AVCaptureDeviceInput *input=[AVCaptureDeviceInput deviceInputWithDevice:device error:&error];
    if(!input) { fail(error.localizedDescription); return NULL; }
    RMCamera *camera=[RMCamera new]; camera->session=[AVCaptureSession new];
    camera->width=width; camera->height=height; camera->lock=[NSLock new];
    camera->queue=dispatch_queue_create("dev.renner.remora.camera",DISPATCH_QUEUE_SERIAL);
    AVCaptureVideoDataOutput *output=[AVCaptureVideoDataOutput new];
    output.videoSettings=@{(id)kCVPixelBufferPixelFormatTypeKey:@(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange)};
    output.alwaysDiscardsLateVideoFrames=YES;
    [output setSampleBufferDelegate:camera queue:camera->queue];
    [camera->session beginConfiguration];
    if(![camera->session canAddInput:input]) { [camera->session commitConfiguration]; fail(@"Cannot configure camera input"); return NULL; }
    [camera->session addInput:input];
    if(![camera->session canAddOutput:output]) { [camera->session commitConfiguration]; fail(@"Cannot configure camera output"); return NULL; }
    [camera->session addOutput:output];
    if(![device lockForConfiguration:&error]) { [camera->session commitConfiguration]; fail(error.localizedDescription); return NULL; }
    device.activeFormat=chosen; device.activeVideoMinFrameDuration=CMTimeMake(fps_den,fps_num); device.activeVideoMaxFrameDuration=CMTimeMake(fps_den,fps_num);
    [device unlockForConfiguration];
    [camera->session commitConfiguration];
    [camera->session startRunning];
    if(!camera->session.running) { fail(@"Camera failed to start"); return NULL; }
    return (__bridge_retained void *)camera;
} }
RMBytes rm_camera_read(void *p) { @autoreleasepool {
    RMCamera *camera=(__bridge RMCamera *)p;
    [camera->lock lock]; RMBytes out=bytes(camera->latest); camera->latest=nil; [camera->lock unlock]; return out;
} }
void rm_camera_close(void *p) { if(p) { @autoreleasepool { RMCamera *camera=CFBridgingRelease(p); [camera->session stopRunning]; dispatch_sync(camera->queue,^{}); } } }

// MP4 H.264/AAC writer on the existing dedicated Rust recorder thread.
@interface RMRecorder : NSObject {
@public AVAssetWriter *writer; AVAssetWriterInput *video,*audio;
    AVAssetWriterInputPixelBufferAdaptor *pixels; int width,height; BOOL finished;
}
@end
@implementation RMRecorder
- (void)dealloc { if(!finished) [writer cancelWriting]; }
@end
static BOOL ready(AVAssetWriterInput *input,AVAssetWriter *writer) {
    // Only the recorder thread waits. No wait touches the RDP session worker.
    CFAbsoluteTime until=CFAbsoluteTimeGetCurrent()+5;
    while(!input.readyForMoreMediaData && writer.status==AVAssetWriterStatusWriting) {
        if(CFAbsoluteTimeGetCurrent()>until) return NO;
        [NSThread sleepForTimeInterval:0.001];
    }
    return input.readyForMoreMediaData && writer.status==AVAssetWriterStatusWriting;
}
void *rm_record_new(const char *path,int width,int height,int fps,int audio) { @autoreleasepool {
    RMRecorder *r=[RMRecorder new]; r->width=width; r->height=height;
    NSURL *url=[NSURL fileURLWithPath:@(path)];
    [[NSFileManager defaultManager] removeItemAtURL:url error:nil];
    NSError *error=nil;
    r->writer=[[AVAssetWriter alloc] initWithURL:url fileType:AVFileTypeMPEG4 error:&error];
    if(!r->writer) { fail(error.localizedDescription); return NULL; }
    NSDictionary *settings=@{AVVideoCodecKey:AVVideoCodecTypeH264,AVVideoWidthKey:@(width),AVVideoHeightKey:@(height),
      AVVideoCompressionPropertiesKey:@{AVVideoAverageBitRateKey:@(MAX(1000000,MIN(40000000,(int64_t)width*height*fps/5))),AVVideoMaxKeyFrameIntervalKey:@(fps*2)}};
    r->video=[AVAssetWriterInput assetWriterInputWithMediaType:AVMediaTypeVideo outputSettings:settings];
    r->video.expectsMediaDataInRealTime=YES;
    r->pixels=[AVAssetWriterInputPixelBufferAdaptor assetWriterInputPixelBufferAdaptorWithAssetWriterInput:r->video
        sourcePixelBufferAttributes:@{(id)kCVPixelBufferPixelFormatTypeKey:@(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
             (id)kCVPixelBufferWidthKey:@(width),(id)kCVPixelBufferHeightKey:@(height),(id)kCVPixelBufferIOSurfacePropertiesKey:@{}}];
    if(![r->writer canAddInput:r->video]) { fail(@"H.264 recording encoder unavailable"); return NULL; }
    [r->writer addInput:r->video];
    if(audio) {
        r->audio=[AVAssetWriterInput assetWriterInputWithMediaType:AVMediaTypeAudio outputSettings:
            @{AVFormatIDKey:@(kAudioFormatMPEG4AAC),AVSampleRateKey:@48000,AVNumberOfChannelsKey:@2,AVEncoderBitRateKey:@128000}];
        r->audio.expectsMediaDataInRealTime=YES;
        if([r->writer canAddInput:r->audio]) [r->writer addInput:r->audio]; else r->audio=nil;
    }
    if(![r->writer startWriting]) { fail(r->writer.error.localizedDescription); return NULL; }
    [r->writer startSessionAtSourceTime:kCMTimeZero];
    return (__bridge_retained void *)r;
} }
int rm_record_has_audio(void *p) { return ((__bridge RMRecorder *)p)->audio!=nil; }
int rm_record_video(void *p,const uint8_t *data,size_t len,int64_t time,int64_t duration) { @autoreleasepool {
    RMRecorder *r=(__bridge RMRecorder *)p;
    if(len!=(size_t)r->width*r->height*3/2) return fail(@"Invalid recorder picture size");
    if(!ready(r->video,r->writer)) return fail(r->writer.error.localizedDescription ?: @"Video encoder timed out");
    CVPixelBufferRef image=NULL;
    CVReturn s=CVPixelBufferPoolCreatePixelBuffer(NULL,r->pixels.pixelBufferPool,&image);
    if(s) return status_error("Recorder pixel buffer",s);
    CVPixelBufferLockBaseAddress(image,0);
    for(int plane=0;plane<2;plane++) {
        uint8_t *dst=CVPixelBufferGetBaseAddressOfPlane(image,plane);
        size_t stride=CVPixelBufferGetBytesPerRowOfPlane(image,plane),rows=plane?r->height/2:r->height;
        for(size_t y=0;y<rows;y++) { memcpy(dst+y*stride,data,r->width); data+=r->width; }
    }
    CVPixelBufferUnlockBaseAddress(image,0);
    BOOL ok=[r->pixels appendPixelBuffer:image withPresentationTime:CMTimeMake(time,10000000)];
    CVPixelBufferRelease(image);
    return ok?0:fail(r->writer.error.localizedDescription ?: @"Cannot append video frame");
} }
int rm_record_audio(void *p,const uint8_t *data,size_t len,int64_t time,int64_t duration) { @autoreleasepool {
    RMRecorder *r=(__bridge RMRecorder *)p; if(!r->audio || !len) return 0;
    if(len%4) return fail(@"Invalid recording PCM alignment");
    if(!ready(r->audio,r->writer)) return fail(r->writer.error.localizedDescription ?: @"Audio encoder timed out");
    AudioStreamBasicDescription f={48000,kAudioFormatLinearPCM,kAudioFormatFlagIsSignedInteger|kAudioFormatFlagIsPacked,4,1,4,2,16,0};
    CMAudioFormatDescriptionRef format=NULL; CMBlockBufferRef block=NULL; CMSampleBufferRef sample=NULL;
    OSStatus s=CMAudioFormatDescriptionCreate(NULL,&f,0,NULL,0,NULL,NULL,&format);
    if(!s) s=CMBlockBufferCreateWithMemoryBlock(NULL,NULL,len,kCFAllocatorDefault,NULL,0,len,0,&block);
    if(!s) s=CMBlockBufferReplaceDataBytes(data,block,0,len);
    CMSampleTimingInfo timing={CMTimeMake(1,48000),CMTimeMake(time,10000000),kCMTimeInvalid}; size_t size=4;
    if(!s) s=CMSampleBufferCreateReady(NULL,block,format,len/4,1,&timing,1,&size,&sample);
    BOOL ok=!s && [r->audio appendSampleBuffer:sample];
    if(sample) CFRelease(sample); if(block) CFRelease(block); if(format) CFRelease(format);
    return ok?0:(s?status_error("Recording audio buffer",s):fail(r->writer.error.localizedDescription));
} }
int rm_record_finish(void *p) { @autoreleasepool {
    RMRecorder *r=(__bridge RMRecorder *)p; if(r->finished) return 0;
    [r->video markAsFinished]; [r->audio markAsFinished];
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    [r->writer finishWritingWithCompletionHandler:^{ dispatch_semaphore_signal(done); }];
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,30*NSEC_PER_SEC))) { [r->writer cancelWriting]; r->finished=YES; return fail(@"MP4 finalization timed out"); }
    r->finished=YES;
    return r->writer.status==AVAssetWriterStatusCompleted?0:fail(r->writer.error.localizedDescription ?: @"Cannot finish recording");
} }
void rm_record_close(void *p) { if(p) { @autoreleasepool { id r=CFBridgingRelease(p); (void)r; } } }

// CredSSP (MS-CSSP 3.1.5) delegates opaque authentication and sealing to GSS.
#import <GSS/GSS.h>
typedef struct { gss_ctx_id_t context; gss_cred_id_t credential; gss_name_t target; } RMGss;
static int gss_error(const char *operation, OM_uint32 major, OM_uint32 minor) {
    return fail([NSString stringWithFormat:@"GSS %s failed (major 0x%08x, minor 0x%08x). Check the Kerberos ticket, realm and server service principal.",operation,major,minor]);
}
void *rm_gss_new(const char *host,const char *user,const char *password) { @autoreleasepool {
    RMGss *g=calloc(1,sizeof(*g)); if(!g) return NULL;
    OM_uint32 minor=0,major=0;
    NSString *service=[@"TERMSRV@" stringByAppendingString:@(host)];
    gss_buffer_desc target={strlen(service.UTF8String),(void *)service.UTF8String};
    major=gss_import_name(&minor,&target,GSS_C_NT_HOSTBASED_SERVICE,&g->target);
    if(GSS_ERROR(major)) { gss_error("import service",major,minor); free(g); return NULL; }
    if(password && *password) {
        gss_name_t name=GSS_C_NO_NAME;
        gss_buffer_desc principal={strlen(user),(void *)user},secret={strlen(password),(void *)password};
        major=gss_import_name(&minor,&principal,GSS_C_NT_USER_NAME,&name);
        if(!GSS_ERROR(major)) major=gss_acquire_cred_with_password(&minor,name,&secret,0,GSS_C_NO_OID_SET,GSS_C_INITIATE,&g->credential,NULL,NULL);
        if(name) gss_release_name(&minor,&name);
        if(GSS_ERROR(major)) { gss_error("acquire credentials",major,minor); gss_release_name(&minor,&g->target); free(g); return NULL; }
    }
    return g;
} }
RMBytes rm_gss_step(void *p,const uint8_t *data,size_t len,int *done,int *error) {
    RMGss *g=p; OM_uint32 minor=0,major=0,flags=0; gss_buffer_desc input={len,(void *)data},output=GSS_C_EMPTY_BUFFER;
    major=gss_init_sec_context(&minor,g->credential,&g->context,g->target,GSS_SPNEGO_MECHANISM,
        GSS_C_MUTUAL_FLAG|GSS_C_CONF_FLAG|GSS_C_INTEG_FLAG|GSS_C_REPLAY_FLAG|GSS_C_SEQUENCE_FLAG,
        0,GSS_C_NO_CHANNEL_BINDINGS,len?&input:GSS_C_NO_BUFFER,NULL,&output,&flags,NULL);
    *error=0; *done=!(major&GSS_S_CONTINUE_NEEDED);
    if(GSS_ERROR(major)) *error=gss_error("context",major,minor);
    if(!*error && *done && !(flags&GSS_C_CONF_FLAG)) *error=fail(@"GSS context has no confidentiality");
    RMBytes result=*error?(RMBytes){0}:bytes([NSData dataWithBytes:output.value length:output.length]);
    gss_release_buffer(&minor,&output); return result;
}
RMBytes rm_gss_seal(void *p,const uint8_t *data,size_t len,int unwrap,int *error) {
    RMGss *g=p; OM_uint32 minor=0,major=0; int encrypted=0;
    gss_buffer_desc input={len,(void *)data},output=GSS_C_EMPTY_BUFFER;
    major=unwrap?gss_unwrap(&minor,g->context,&input,&output,&encrypted,NULL):gss_wrap(&minor,g->context,1,GSS_C_QOP_DEFAULT,&input,&encrypted,&output);
    *error=0;
    if(GSS_ERROR(major)) *error=gss_error(unwrap?"unwrap":"wrap",major,minor);
    else if(!encrypted) *error=fail(@"GSS refused unencrypted CredSSP data");
    RMBytes result=*error?(RMBytes){0}:bytes([NSData dataWithBytes:output.value length:output.length]);
    gss_release_buffer(&minor,&output); return result;
}
void rm_gss_close(void *p) {
    RMGss *g=p; if(!g) return; OM_uint32 minor=0;
    if(g->context) gss_delete_sec_context(&minor,&g->context,GSS_C_NO_BUFFER);
    if(g->credential) gss_release_cred(&minor,&g->credential);
    if(g->target) gss_release_name(&minor,&g->target); free(g);
}

// AAC-LC / MP3 packets negotiated by MS-RDPEA, decoded by AudioConverter.
typedef struct { AudioConverterRef converter; uint32_t channels; } RMCodec;
void *rm_codec_new(int codec,uint32_t rate,uint32_t channels,const uint8_t *cookie,size_t cookie_len) {
    RMCodec *d=calloc(1,sizeof(*d)); if(!d) return NULL; d->channels=channels;
    AudioStreamBasicDescription input={0},output={0};
    input.mSampleRate=output.mSampleRate=rate; input.mChannelsPerFrame=output.mChannelsPerFrame=channels;
    input.mFormatID=codec==1?kAudioFormatMPEG4AAC:kAudioFormatMPEGLayer3;
    input.mFramesPerPacket=codec==1?1024:1152;
    output.mFormatID=kAudioFormatLinearPCM; output.mFormatFlags=kAudioFormatFlagIsSignedInteger|kAudioFormatFlagIsPacked;
    output.mBitsPerChannel=16; output.mFramesPerPacket=1; output.mBytesPerFrame=output.mBytesPerPacket=channels*2;
    OSStatus s=AudioConverterNew(&input,&output,&d->converter);
    if(s) {status_error("AudioConverter create",s);free(d);return NULL;}
    if(!s && cookie_len) {
        // ISO/IEC 14496-1 ES_Descriptor containing DecoderConfig and the ASC.
        uint8_t esds[64]={0}; size_t n=0;
        esds[n++]=3;esds[n++]=(uint8_t)(23+cookie_len);esds[n++]=0;esds[n++]=1;esds[n++]=0;
        esds[n++]=4;esds[n++]=(uint8_t)(15+cookie_len);esds[n++]=0x40;esds[n++]=0x15;
        n+=11;esds[n++]=5;esds[n++]=(uint8_t)cookie_len;
        if(cookie_len>16){status_error("AAC cookie length",-1);AudioConverterDispose(d->converter);free(d);return NULL;}
        memcpy(esds+n,cookie,cookie_len);n+=cookie_len;esds[n++]=6;esds[n++]=1;esds[n++]=2;
        s=AudioConverterSetProperty(d->converter,kAudioConverterDecompressionMagicCookie,(UInt32)n,esds);
    }
    if(s) {status_error("AudioConverter cookie",s);if(d->converter) AudioConverterDispose(d->converter);free(d);return NULL;}
    return d;
}
typedef struct {const uint8_t *data;size_t len;uint32_t channels;BOOL used;AudioStreamPacketDescription packet;} CodecPacket;
static OSStatus codec_input(AudioConverterRef converter,UInt32 *packets,AudioBufferList *out,AudioStreamPacketDescription **desc,void *p) {
    CodecPacket *packet=p;
    if(packet->used) {*packets=0;return 0;}
    packet->used=YES;*packets=1;
    out->mNumberBuffers=1;out->mBuffers[0].mData=(void *)packet->data;
    out->mBuffers[0].mDataByteSize=(UInt32)packet->len;out->mBuffers[0].mNumberChannels=packet->channels;
    packet->packet=(AudioStreamPacketDescription){0,0,(UInt32)packet->len};if(desc)*desc=&packet->packet;return 0;
}
RMBytes rm_codec_decode(void *p,const uint8_t *data,size_t len,int *error) {
    RMCodec *d=p;*error=0;
    // Strip the optional ADTS header; AudioConverter consumes raw AAC access units.
    if(len>=7 && data[0]==0xff && (data[1]&0xf6)==0xf0) {
        size_t header=(data[1]&1)?7:9;
        if(len<header) {*error=fail(@"Truncated ADTS frame");return(RMBytes){0};}
        data+=header;len-=header;
    }
    UInt32 frames=8192;size_t capacity=(size_t)frames*d->channels*2;
    uint8_t *out=malloc(capacity);if(!out){*error=fail(@"Audio decode allocation failed");return(RMBytes){0};}
    AudioBufferList buffers={1,{{d->channels,(UInt32)capacity,out}}};
    CodecPacket packet={data,len,d->channels,NO,{0}};
    OSStatus s=AudioConverterFillComplexBuffer(d->converter,codec_input,&packet,&frames,&buffers,NULL);
    if(s) {free(out);*error=status_error("Audio decode",s);return(RMBytes){0};}
    return(RMBytes){out,buffers.mBuffers[0].mDataByteSize};
}
void rm_codec_close(void *p) {RMCodec *d=p;if(d){AudioConverterDispose(d->converter);free(d);}}

// A compact toolbar gives the system buttons a 40 pt row. AppKit owns
// their layout, actions and hover menus, while the empty part of the
// transparent title bar passes clicks through to the winit content view.
double rm_main_titlebar(void *view, int *rtl) {
    NSView *content = (__bridge NSView *)view;
    NSWindow *window = content.window;
    window.toolbarStyle = NSWindowToolbarStyleUnifiedCompact;
    window.titlebarSeparatorStyle = NSTitlebarSeparatorStyleNone;
    window.toolbar = [[NSToolbar alloc] initWithIdentifier:@"RemoraMainToolbar"];
    window.toolbar.visible = YES;
    window.showsToolbarButton = NO;

    [content.superview layoutSubtreeIfNeeded];
    *rtl = window.windowTitlebarLayoutDirection == NSUserInterfaceLayoutDirectionRightToLeft;
    NSButton *zoom = [window standardWindowButton:NSWindowZoomButton];
    if (!zoom) return 0;
    NSRect frame = [content convertRect:zoom.bounds fromView:zoom];
    return *rtl ? NSMaxX(content.bounds) - NSMinX(frame) : NSMaxX(frame);
}

// AppKit RemoteApp ownership and non-activating windows (MS-RDPERP).
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
static BOOL never_key(id self, SEL selector) { return NO; }
void rm_window_no_activate(void *view) {
    NSWindow *window=((__bridge NSView *)view).window;
    Class original=object_getClass(window);
    NSString *name=[@"RMNonActivating_" stringByAppendingString:NSStringFromClass(original)];
    Class subclass=NSClassFromString(name);
    if(!subclass) {
        subclass=objc_allocateClassPair(original,name.UTF8String,0);
        class_addMethod(subclass,@selector(canBecomeKeyWindow),(IMP)never_key,"c@:");
        class_addMethod(subclass,@selector(canBecomeMainWindow),(IMP)never_key,"c@:");
        objc_registerClassPair(subclass);
    }
    object_setClass(window,subclass);
}
void rm_window_owner(void *view,void *owner) {
    NSWindow *window=((__bridge NSView *)view).window;
    NSWindow *parent=((__bridge NSView *)owner).window;
    if(parent && parent!=window) [parent addChildWindow:window ordered:NSWindowAbove];
}
void rm_window_region(void *view,const int32_t *rects,size_t count,int whole,double scale) {
    NSView *v=(__bridge NSView *)view; v.wantsLayer=YES;
    if(whole) {v.layer.mask=nil;return;}
    NSWindow *window=v.window;window.opaque=NO;window.backgroundColor=NSColor.clearColor;
    CGMutablePathRef path=CGPathCreateMutable();
    for(size_t i=0;i<count;i++) {
        const int32_t *r=rects+i*4;
        double x=r[0]/scale,y=r[1]/scale,w=r[2]/scale,h=r[3]/scale;
        if(!v.isFlipped) y=v.bounds.size.height-y-h;
        CGPathAddRect(path,NULL,CGRectMake(x,y,w,h));
    }
    CAShapeLayer *mask=[CAShapeLayer layer];mask.frame=v.bounds;mask.path=path;v.layer.mask=mask;
    CGPathRelease(path);[window invalidateShadow];
}

// Store remembered vault keys in this user's non-synchronizing Keychain.
// Disk files contain only an opaque persistent reference, never the key material.
RMBytes rm_key_protect(const uint8_t *data,size_t len,int *error) { @autoreleasepool {
    NSData *secret=[NSData dataWithBytes:data length:len]; CFTypeRef reference=NULL;
    NSDictionary *query=@{(id)kSecClass:(id)kSecClassGenericPassword,
        (id)kSecAttrService:@"dev.renner.remora",(id)kSecAttrAccount:NSUUID.UUID.UUIDString,
        (id)kSecAttrAccessible:(id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        (id)kSecAttrSynchronizable:@NO,(id)kSecValueData:secret,(id)kSecReturnPersistentRef:@YES};
    OSStatus s=SecItemAdd((__bridge CFDictionaryRef)query,&reference);*error=0;
    if(s) {*error=status_error("Keychain save",s);return(RMBytes){0};}
    RMBytes out=bytes((__bridge NSData *)reference);CFRelease(reference);return out;
} }
RMBytes rm_key_unprotect(const uint8_t *data,size_t len,int *error) { @autoreleasepool {
    NSData *reference=[NSData dataWithBytes:data length:len];CFTypeRef result=NULL;
    NSDictionary *query=@{(id)kSecValuePersistentRef:reference,(id)kSecReturnData:@YES,(id)kSecMatchLimit:(id)kSecMatchLimitOne,
                         (id)kSecAttrService:@"dev.renner.remora"};
    OSStatus s=SecItemCopyMatching((__bridge CFDictionaryRef)query,&result);*error=0;
    if(s) {*error=status_error("Keychain read",s);return(RMBytes){0};}
    RMBytes out=bytes((__bridge NSData *)result);CFRelease(result);return out;
} }

int rm_clip_set_files(const uint8_t *data,size_t len) { @autoreleasepool {
    NSArray *paths=[NSJSONSerialization JSONObjectWithData:[NSData dataWithBytes:data length:len] options:0 error:nil];
    if(![paths isKindOfClass:NSArray.class]) return -1;
    NSMutableArray *urls=[NSMutableArray array];
    for(NSString *path in paths) {if(![path isKindOfClass:NSString.class]) return -1;[urls addObject:[NSURL fileURLWithPath:path]];}
    NSPasteboard *pb=NSPasteboard.generalPasteboard;[pb clearContents];return [pb writeObjects:urls]?0:-1;
} }
RMBytes rm_clip_png(void) { @autoreleasepool {
    NSPasteboard *pb=NSPasteboard.generalPasteboard;
    NSData *png=[pb dataForType:NSPasteboardTypePNG];if(png) return bytes(png);
    NSData *tiff=[pb dataForType:NSPasteboardTypeTIFF];
    NSBitmapImageRep *image=tiff?[NSBitmapImageRep imageRepWithData:tiff]:nil;
    return bytes([image representationUsingType:NSBitmapImageFileTypePNG properties:@{}]);
} }

// Container validation for deterministic recorder regression tests (no devices).
RMBytes rm_media_probe(const char *path) { @autoreleasepool {
    AVURLAsset *asset=[AVURLAsset URLAssetWithURL:[NSURL fileURLWithPath:@(path)] options:nil];
    dispatch_semaphore_t done=dispatch_semaphore_create(0);
    __block NSArray<AVAssetTrack *> *tracks=nil;
    [asset loadTracksWithMediaType:AVMediaTypeVideo completionHandler:^(NSArray<AVAssetTrack *> *t,NSError *e){tracks=t;dispatch_semaphore_signal(done);}];
    if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,10*NSEC_PER_SEC)) || !tracks.count) return json(@{});
    NSError *error=nil;AVAssetReader *reader=[[AVAssetReader alloc] initWithAsset:asset error:&error];
    AVAssetReaderTrackOutput *video=[AVAssetReaderTrackOutput assetReaderTrackOutputWithTrack:tracks.firstObject outputSettings:nil];
    if(![reader canAddOutput:video]) return json(@{});[reader addOutput:video];
    if(![reader startReading]) return json(@{});
    int count=0;CMSampleBufferRef sample=NULL;
    while((sample=[video copyNextSampleBuffer])) {count+=(int)CMSampleBufferGetNumSamples(sample);CFRelease(sample);}
    return json(@{@"frames":@(count),@"valid":(reader.status==AVAssetReaderStatusCompleted?@YES:@NO)});
} }

#import <Carbon/Carbon.h>
static atomic_uint cached_layout=0;
uint32_t rm_keyboard_layout(void) { @autoreleasepool {
    if(!NSThread.isMainThread) return atomic_load(&cached_layout);
    TISInputSourceRef source=TISCopyCurrentKeyboardInputSource(); if(!source)return 0;
    NSString *identifier=(__bridge NSString *)TISGetInputSourceProperty(source,kTISPropertyInputSourceID);
    uint32_t result=0;
    if([identifier containsString:@"Japanese"] || [identifier containsString:@"Kotoeri"])result=0x0411;
    else if([identifier containsString:@"German"])result=0x0407;
    else if([identifier containsString:@"Dvorak"])result=0x00010409;
    else if([identifier containsString:@"British"])result=0x0809;
    else if([identifier containsString:@"French"])result=0x040c;
    else if([identifier containsString:@"Spanish"])result=0x040a;
    else if([identifier containsString:@"Italian"])result=0x0410;
    else if([identifier containsString:@"Korean"])result=0x0412;
    else if([identifier hasSuffix:@".US"] || [identifier hasSuffix:@".ABC"])result=0x0409;
    CFRelease(source);atomic_store(&cached_layout,result);return result;
} }
uint32_t rm_lock_state(void) {
    return (CGEventSourceFlagsState(kCGEventSourceStateCombinedSessionState)&kCGEventFlagMaskAlphaShift)?4:0;
}
int rm_open_web(const char *url) { @autoreleasepool {
    NSURL *target=[NSURL URLWithString:@(url)];if(!target)return -1;
    __block BOOL ok=NO;on_main(^{ok=[NSWorkspace.sharedWorkspace openURL:target];});return ok?0:-1;
} }
int rm_clip_set_png(const uint8_t *data,size_t len) { @autoreleasepool {
    NSData *png=[NSData dataWithBytes:data length:len];NSPasteboard *pb=NSPasteboard.generalPasteboard;
    [pb clearContents];return [pb setData:png forType:NSPasteboardTypePNG]?0:-1;
} }

// Lazy native pasteboard offers: server data is fetched only when another app pastes.
#include <stdatomic.h>
typedef RMBytes (*RMClipFetch)(void *,int);
typedef void (*RMClipDrop)(void *);
static atomic_uint_fast64_t clipboard_id=0;
static atomic_uint clipboard_sequence=0;
@interface RMClipProvider : NSObject<NSPasteboardItemDataProvider> {
@public void *context; RMClipFetch fetch; RMClipDrop releaseContext; uint64_t identifier;
}
@end
@implementation RMClipProvider
- (void)pasteboard:(NSPasteboard *)pasteboard item:(NSPasteboardItem *)item provideDataForType:(NSPasteboardType)type {
    @autoreleasepool {
        if(atomic_load(&clipboard_id)!=identifier) return;
        int kind=[type isEqualToString:NSPasteboardTypeString]?0:([type isEqualToString:@"NSFilenamesPboardType"]?3:([type isEqualToString:NSPasteboardTypePNG]?1:2));
        RMBytes data=fetch(context,kind);if(!data.data)return;
        NSData *value=[NSData dataWithBytesNoCopy:data.data length:data.len freeWhenDone:YES];
        if(kind==0) {
            NSString *text=[[NSString alloc] initWithData:value encoding:NSUTF8StringEncoding];if(text)[item setString:text forType:type];
        } else if(kind==3) {
            id paths=[NSJSONSerialization JSONObjectWithData:value options:0 error:nil];
            if([paths isKindOfClass:NSArray.class]) [item setPropertyList:paths forType:type];
        } else if(kind==2) {
            NSBitmapImageRep *image=[NSBitmapImageRep imageRepWithData:value];
            NSData *tiff=image.TIFFRepresentation;if(tiff)[item setData:tiff forType:type];
        } else [item setData:value forType:type];
    }
}
- (void)dealloc { if(context)releaseContext(context); }
@end
static RMClipProvider *current_provider;
void rm_clip_offer(void *context,RMClipFetch fetch,RMClipDrop releaseContext,uint64_t identifier,int text,int png,int dib,int files) {
    RMClipProvider *provider=[RMClipProvider new];provider->context=context;provider->fetch=fetch;provider->releaseContext=releaseContext;provider->identifier=identifier;
    dispatch_async(dispatch_get_main_queue(),^{ @autoreleasepool {
        NSPasteboard *pb=NSPasteboard.generalPasteboard;[pb clearContents];
        NSMutableArray *types=[NSMutableArray array];
        if(text)[types addObject:NSPasteboardTypeString];if(png)[types addObject:NSPasteboardTypePNG];
        else if(dib)[types addObject:NSPasteboardTypeTIFF];
        if(files)[types addObject:@"NSFilenamesPboardType"];
        NSPasteboardItem *item=[NSPasteboardItem new];[item setDataProvider:provider forTypes:types];[pb writeObjects:@[item]];
        current_provider=provider;atomic_store(&clipboard_id,identifier);atomic_store(&clipboard_sequence,(unsigned)pb.changeCount);
    }});
}
int rm_clip_owned(uint64_t identifier) {
    return identifier && atomic_load(&clipboard_id)==identifier && atomic_load(&clipboard_sequence)==(unsigned)NSPasteboard.generalPasteboard.changeCount;
}
void rm_clip_withdraw(uint64_t identifier) {
    dispatch_async(dispatch_get_main_queue(),^{ @autoreleasepool {
        if(atomic_load(&clipboard_id)==identifier) {
            if(rm_clip_owned(identifier)) [NSPasteboard.generalPasteboard clearContents];
            atomic_store(&clipboard_id,0);current_provider=nil;
        }
    }});
}

// Session-only interception of local system shortcuts. Accessibility permission
// is requested only when the user asks to send system shortcuts to the remote.
#import <ApplicationServices/ApplicationServices.h>
typedef void (*RMKeySink)(uint32_t,int);
static RMKeySink key_sink;
static CFMachPortRef key_tap;
static CFRunLoopSourceRef key_source;
static atomic_bool keys_active=false;
static BOOL captured_keys[128];
static CGEventRef key_event(CGEventTapProxy proxy,CGEventType type,CGEventRef event,void *context) {
    if(type==kCGEventTapDisabledByTimeout || type==kCGEventTapDisabledByUserInput) {if(key_tap)CGEventTapEnable(key_tap,true);return event;}
    if(!atomic_load(&keys_active)) return event;
    uint32_t code=(uint32_t)CGEventGetIntegerValueField(event,kCGKeyboardEventKeycode);
    if(code>=128) return event;
    CGEventFlags flags=CGEventGetFlags(event);
    BOOL command=flags&kCGEventFlagMaskCommand,alt=flags&kCGEventFlagMaskAlternate,ctrl=flags&kCGEventFlagMaskControl;
    if(type==kCGEventFlagsChanged && (code==54 || code==55)) {
        BOOL down=command && !captured_keys[code];captured_keys[code]=down;if(key_sink)key_sink(code,down);return NULL;
    }
    if(type==kCGEventKeyDown && (command || (alt&&(code==48 || code==53 || code==49)) || (ctrl&&code==53))) {
        captured_keys[code]=YES;if(key_sink)key_sink(code,1);return NULL;
    }
    if(type==kCGEventKeyUp && captured_keys[code]) {captured_keys[code]=NO;if(key_sink)key_sink(code,0);return NULL;}
    return event;
}
void rm_keys_install(RMKeySink sink) {key_sink=sink;}
int rm_keys_active(void) {return atomic_load(&keys_active);}
void rm_keys_enable(int active) {
    if(!active) {atomic_store(&keys_active,false);memset(captured_keys,0,sizeof(captured_keys));return;}
    if(!key_tap) {
        static BOOL asked=NO;
        if(!AXIsProcessTrusted()) {
            if(!asked) {asked=YES;AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)@{(__bridge NSString *)kAXTrustedCheckOptionPrompt:@YES});}
            return;
        }
        CGEventMask mask=CGEventMaskBit(kCGEventKeyDown)|CGEventMaskBit(kCGEventKeyUp)|CGEventMaskBit(kCGEventFlagsChanged);
        key_tap=CGEventTapCreate(kCGSessionEventTap,kCGHeadInsertEventTap,kCGEventTapOptionDefault,mask,key_event,NULL);
        if(!key_tap)return;
        key_source=CFMachPortCreateRunLoopSource(NULL,key_tap,0);
        CFRunLoopAddSource(CFRunLoopGetMain(),key_source,kCFRunLoopCommonModes);CGEventTapEnable(key_tap,true);
    }
    atomic_store(&keys_active,true);
}
