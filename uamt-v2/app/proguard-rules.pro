# UAMT V2 — Keep embedded APK modding engines intact
-keep class com.android.apksig.** { *; }
-keep class com.android.tools.smali.dexlib2.** { *; }
-keep class org.tukaani.xz.** { *; }
-keep class com.google.common.collect.** { *; }

-dontwarn com.android.apksig.**
-dontwarn com.android.tools.smali.**
-dontwarn org.tukaani.xz.**
-dontwarn com.google.guava.**
-dontwarn com.google.common.**
-dontwarn javax.annotation.**
-dontwarn org.checkerframework.**
-dontwarn com.google.errorprone.**
-dontwarn com.google.j2objc.**
-dontwarn java.lang.invoke.StringConcatFactory
