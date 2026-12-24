# Keep the serialization classes for VSS API
-keepattributes RuntimeVisibleAnnotations, AnnotationDefault
-keep class net.keysupport.validator.data.** { *; }
-keep @kotlinx.serialization.Serializable class * { *; }

# javax.crypto.KEM is available at runtime on Android 16+ (API 36+) and guarded by SDK_INT
-dontwarn javax.crypto.KEM
-dontwarn javax.crypto.KEM$*
